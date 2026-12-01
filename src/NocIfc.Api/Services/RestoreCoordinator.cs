using System.Collections.Concurrent;
using System.Diagnostics;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using NocIfc.Application.Abstractions.BackupRestore;

namespace NocIfc.Api.Services;

public sealed class RestoreCoordinator(
    IBackupManager backups,
    IRestoreMaintenanceControl control,
    AiopsWebSocketHub websockets,
    ILogger<RestoreCoordinator> logger) : IHostedService
{
    private static readonly TimeSpan QuiesceTimeout = TimeSpan.FromMinutes(10);
    private readonly ConcurrentDictionary<string, Lazy<Task>> running = new(StringComparer.Ordinal);

    public Task StartAsync(CancellationToken cancellationToken)
    {
        if (control.GetActiveRestore() is { } active)
        {
            logger.LogWarning("Resuming persisted restore after API startup restore_id={RestoreId} stage_id={StageId}",
                active.RestoreId, active.StageId);
            Launch(active);
        }
        return Task.CompletedTask;
    }

    public Task StopAsync(CancellationToken cancellationToken) => Task.CompletedTask;

    public async Task<string> StartRestoreAsync(string stageId, string requestedBy)
    {
        var request = control.BeginRestore(stageId, requestedBy);
        logger.LogInformation("UI restore accepted restore_id={RestoreId} stage_id={StageId}", request.RestoreId, stageId);
        var closeTimer = Stopwatch.StartNew();
        await websockets.CloseAllAsync(reason: "Database restore in progress");
        logger.LogInformation("Restore WebSocket clients disconnected restore_id={RestoreId} elapsed_ms={ElapsedMs}",
            request.RestoreId, closeTimer.ElapsedMilliseconds);
        Launch(request);
        return request.RestoreId;
    }

    private void Launch(RestoreControlRequest request)
    {
        var task = running.GetOrAdd(request.RestoreId,
            _ => new Lazy<Task>(() => Task.Run(() => RunRestoreAsync(request)), LazyThreadSafetyMode.ExecutionAndPublication));
        _ = task.Value;
    }

    private async Task RunRestoreAsync(RestoreControlRequest request)
    {
        var timer = Stopwatch.StartNew();
        logger.LogInformation("Restore task started restore_id={RestoreId} stage_id={StageId}",
            request.RestoreId, request.StageId);
        try
        {
            control.UpdateRestore(request.RestoreId, "quiescing", "Pausing API and worker writers.", 5);
            var quiesceTimer = Stopwatch.StartNew();
            await WaitForWritersAsync(request.RestoreId, CancellationToken.None);
            logger.LogInformation("Restore writers quiesced restore_id={RestoreId} elapsed_ms={ElapsedMs}",
                request.RestoreId, quiesceTimer.ElapsedMilliseconds);
            control.UpdateRestore(request.RestoreId, "restoring", "Validating and installing the encrypted database snapshot.", 20);
            var result = backups.RestoreStagedBackup(request.StageId, maintenanceConfirmed: true,
                (message, percent) =>
                {
                    logger.LogInformation("Restore phase update restore_id={RestoreId} stage_id={StageId} percent={Percent} message={Message}",
                        request.RestoreId, request.StageId, percent, message);
                    control.UpdateRestore(request.RestoreId, "restoring", message, percent);
                });
            control.UpdateRestore(request.RestoreId, "reloading", "Reloading data from the restored SQLite database.", 95);
            control.FinishRestore(request.RestoreId, "complete",
                "Restore completed. Restored sessions and account links were invalidated; sign in again.", result);
            logger.LogInformation("Restore task completed restore_id={RestoreId} stage_id={StageId} elapsed_ms={ElapsedMs} table_count={TableCount} staged_packages_cleared={StagedPackagesCleared}",
                request.RestoreId, request.StageId, timer.ElapsedMilliseconds, result.TableCount,
                result.StagedPackagesCleared);
        }
        catch (Exception exception)
        {
            logger.LogError(exception, "C# UI-initiated restore failed restore_id={RestoreId} stage_id={StageId} elapsed_ms={ElapsedMs}",
                request.RestoreId, request.StageId, timer.ElapsedMilliseconds);
            try
            {
                control.FinishRestore(request.RestoreId, "error",
                    string.IsNullOrWhiteSpace(exception.Message)
                        ? "Restore failed; the existing database was preserved or rolled back."
                        : exception.Message[..Math.Min(exception.Message.Length, 500)]);
            }
            catch (Exception finishException)
            {
                logger.LogError(finishException, "Unable to release restore maintenance mode restore_id={RestoreId}",
                    request.RestoreId);
            }
        }
        finally
        {
            running.TryRemove(request.RestoreId, out _);
        }
    }

    private async Task WaitForWritersAsync(string restoreId, CancellationToken cancellationToken)
    {
        var deadline = DateTimeOffset.UtcNow + QuiesceTimeout;
        var started = Stopwatch.StartNew();
        var nextHeartbeat = DateTimeOffset.UtcNow + TimeSpan.FromSeconds(10);
        string? lastMessage = null;
        while (DateTimeOffset.UtcNow < deadline)
        {
            if (control.GetActiveRestore()?.RestoreId != restoreId)
            {
                throw new InvalidOperationException("Restore maintenance mode was cleared before writers quiesced.");
            }
            var worker = control.GetProcessStatus("worker", restoreId);
            var webhook = control.GetProcessStatus("webhook", restoreId);
            var pending = new List<string>();
            if (control.ActiveApiRequests > 0 || control.ActiveApiBackgroundWriters > 0)
            {
                pending.Add("API requests/background tasks");
            }
            if (worker is null || worker.State != "paused" || worker.Active > 0) pending.Add("scheduler worker");
            if (webhook is null || webhook.State != "paused" || webhook.Active > 0) pending.Add("webhook gateway");
            if (pending.Count == 0)
            {
                logger.LogInformation("Restore writer drain completed restore_id={RestoreId} elapsed_ms={ElapsedMs} active_api_requests={ActiveApiRequests} active_api_writers={ActiveApiWriters} worker_active={WorkerActive} webhook_active={WebhookActive}",
                    restoreId, started.ElapsedMilliseconds, control.ActiveApiRequests,
                    control.ActiveApiBackgroundWriters, worker?.Active ?? 0, webhook?.Active ?? 0);
                return;
            }
            var message = $"Waiting for {string.Join(" and ", pending)} to finish active writes.";
            if (!string.Equals(message, lastMessage, StringComparison.Ordinal))
            {
                control.UpdateRestore(restoreId, "quiescing", message, 5);
                lastMessage = message;
            }
            if (DateTimeOffset.UtcNow >= nextHeartbeat)
            {
                logger.LogInformation("Restore still waiting for writers restore_id={RestoreId} elapsed_ms={ElapsedMs} active_api_requests={ActiveApiRequests} active_api_writers={ActiveApiWriters} worker_state={WorkerState} worker_active={WorkerActive} webhook_state={WebhookState} webhook_active={WebhookActive}",
                    restoreId, started.ElapsedMilliseconds, control.ActiveApiRequests,
                    control.ActiveApiBackgroundWriters, worker?.State, worker?.Active ?? 0,
                    webhook?.State, webhook?.Active ?? 0);
                nextHeartbeat = DateTimeOffset.UtcNow + TimeSpan.FromSeconds(10);
            }
            await Task.Delay(TimeSpan.FromMilliseconds(500), cancellationToken);
        }
        throw new TimeoutException(
            "The API and worker did not become idle within the maintenance window. No restore was installed; retry after active work completes.");
    }
}
