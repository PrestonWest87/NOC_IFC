using Microsoft.AspNetCore.Mvc;
using NocIfc.Application.Abstractions.BackupRestore;
using NocIfc.Api.Services;
using NocIfc.Infrastructure.Persistence.Sqlite;

namespace NocIfc.Api.Controllers;

[ApiController]
public sealed class DiagnosticsController(
    SqliteReadinessProbe database,
    IRestoreMaintenanceControl restore,
    AiopsWebSocketHub websockets,
    ILogger<DiagnosticsController> logger) : ControllerBase
{
    [HttpGet("/health")]
    public IActionResult Health() => Ok(new { status = "ok", ws_clients = websockets.Count });

    [HttpGet("/ready")]
    public async Task<IActionResult> Readiness(CancellationToken cancellationToken)
    {
        if (restore.MaintenanceRequested)
        {
            return StatusCode(StatusCodes.Status503ServiceUnavailable, new { detail = "database restore in progress" });
        }
        try
        {
            if (await database.IsReadyAsync(cancellationToken))
            {
                return Ok(new { status = "ready" });
            }

            logger.LogWarning(
                "SQLite database is not at expected EF migration {ExpectedMigration}; run NocIfc.Migrator.",
                SqliteReadinessProbe.ExpectedMigration);
        }
        catch (Exception exception)
        {
            logger.LogWarning(exception, "SQLite readiness check failed.");
        }

        return StatusCode(StatusCodes.Status503ServiceUnavailable, new { detail = "database unavailable" });
    }
}
