# `NocIfc.Api/Services/RestoreCoordinator.cs`

**Source:** [`src/NocIfc.Api/Services/RestoreCoordinator.cs`](../../../../src/NocIfc.Api/Services/RestoreCoordinator.cs)

## Hosted service and entry point

`RestoreCoordinator` is a singleton `IHostedService` responsible for orchestrating full UI-initiated restore. On API startup it checks the shared active-restore marker and relaunches a pending restore, allowing recovery after the API process restarts mid-operation. `StartAsync`/`StopAsync` otherwise perform no long-running loop.

`StartRestoreAsync(stageId, requestedBy)` atomically begins a restore marker/progress record, closes all WebSockets, then schedules one `RunRestoreAsync` task per restore ID. Expensive package validation runs in that background task after the ID is available to the UI. A concurrent duplicate launch returns the same `Lazy<Task>`; the coordinator does not start two restore jobs for one marker.

## Quiesce and install sequence

The background task reports progress, waits up to ten minutes for:

- API request and background-writer counters to reach zero;
- a fresh Worker status reporting `paused` with zero active work;
- a fresh Webhook status reporting `paused` with zero active work.

The Worker/Webhook status freshness and process ID matching are enforced by `IRestoreMaintenanceControl`. The coordinator checks the active restore ID during polling and fails if maintenance was cleared before drain. Poll interval is 500 ms. Timeout fails before installation and leaves the current DB unmodified.

After drain, it calls `RestoreStagedBackup(..., maintenanceConfirmed:true)` with a progress callback that persists the validation, safety-backup, rollback, and install phases. It then reports reload progress, marks completion, and removes the active marker. Restored sessions/account links have already been invalidated by the backup manager. Structured logs carry both restore and stage IDs at start/completion, phase updates, quiesce heartbeat, and failures. Any failure is logged with exception and elapsed time, then converted into bounded progress text; a second guarded `FinishRestore(error, ...)` attempt releases maintenance state. If even that fails, an error is logged and the marker may remain for operator recovery.

## Concurrency and lifetime

`running` is a process-local concurrent map keyed by restore ID. The durable marker/status files provide restart recovery and cross-process observation; the coordinator itself does not cancel restore after it starts. The Settings UI persists the restore ID and resumes polling this status after navigation or reload. See [restore operations](../../../MAINTENANCE.md#restore-and-disaster-recovery) for the operator flow.
