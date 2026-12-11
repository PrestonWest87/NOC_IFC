using Microsoft.AspNetCore.Mvc;
using NocIfc.Api.Services;
using NocIfc.Application.Abstractions.BackupRestore;
using NocIfc.Application.Abstractions.Settings;
using NocIfc.Domain.BackupRestore;
using NocIfc.Infrastructure.Persistence.Sqlite;

namespace NocIfc.Api.Controllers;

/// <summary>
/// Platform health for the frontend status bar: database readiness, restore maintenance, an in-progress backup, and
/// the worker and webhook heartbeats those processes publish every few seconds, and whether AI and outbound email are
/// switched on (so pages can disable actions that would fail). Requires a signed-in session.
/// </summary>
[ApiController]
[Route("api/v1/system")]
public sealed class SystemStatusController(
    SqliteReadinessProbe database,
    IRestoreMaintenanceControl restore,
    IBackupManager backups,
    AiopsWebSocketHub websockets,
    IAiSmtpSettingsStore aiSmtp,
    ILogger<SystemStatusController> logger) : ControllerBase
{
    /// <summary>A heartbeat older than this means the process stopped publishing (worker: 2 s, webhook: 5 s).</summary>
    public static readonly TimeSpan StaleAfter = TimeSpan.FromSeconds(30);

    [HttpGet("status")]
    public async Task<IActionResult> Status(CancellationToken cancellationToken)
    {
        var now = DateTimeOffset.UtcNow;
        bool databaseReady;
        try
        {
            databaseReady = await database.IsReadyAsync(cancellationToken);
        }
        catch (Exception exception) when (exception is not OperationCanceledException)
        {
            logger.LogWarning(exception, "SQLite readiness check failed for the system status endpoint.");
            databaseReady = false;
        }

        ActiveBackup? backup = null;
        try
        {
            backup = backups.GetActiveBackup();
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
            logger.LogWarning(exception, "Active backup check failed for the system status endpoint.");
        }

        bool? aiEnabled = null, emailEnabled = null;
        if (databaseReady)
        {
            try
            {
                var settings = await aiSmtp.GetAsync(cancellationToken);
                aiEnabled = settings?.IsActive == true;
                emailEnabled = settings?.SmtpEnabled == true;
            }
            catch (Exception exception) when (exception is not OperationCanceledException)
            {
                logger.LogWarning(exception, "AI/SMTP settings read failed for the system status endpoint.");
            }
        }

        return Ok(new
        {
            checked_at = now,
            maintenance = restore.MaintenanceRequested,
            database = databaseReady ? "ok" : "unavailable",
            worker = Describe(restore.GetLatestProcessStatus("worker"), now),
            webhook = Describe(restore.GetLatestProcessStatus("webhook"), now),
            websocket_clients = websockets.Count,
            backup = backup is null ? null : new { kind = backup.Kind, started_at = backup.StartedAt },
            // null when unknown (database unavailable); the frontend then leaves actions enabled.
            ai_enabled = aiEnabled,
            email_enabled = emailEnabled,
        });
    }

    /// <summary>ok (running and fresh), paused (draining or paused for a restore), stale (no recent heartbeat), or unknown (never published).</summary>
    public static ProcessHealth Describe(RestoreProcessStatus? status, DateTimeOffset now)
    {
        if (status is null) return new ProcessHealth("unknown", null, null);
        var health = now - status.UpdatedAt > StaleAfter ? "stale" : status.State == "running" ? "ok" : "paused";
        return new ProcessHealth(health, status.State, status.UpdatedAt);
    }

    public sealed record ProcessHealth(
        [property: System.Text.Json.Serialization.JsonPropertyName("status")] string Status,
        [property: System.Text.Json.Serialization.JsonPropertyName("state")] string? State,
        [property: System.Text.Json.Serialization.JsonPropertyName("updated_at")] DateTimeOffset? UpdatedAt);
}
