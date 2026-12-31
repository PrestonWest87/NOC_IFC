# `NocIfc.Api/Services/RestoreCoordinator.cs`

**Source:** [`src/NocIfc.Api/Services/RestoreCoordinator.cs`](../../../../src/NocIfc.Api/Services/RestoreCoordinator.cs)

## Hosted service and entry point

`RestoreCoordinator` is a singleton `IHostedService` responsible for orchestrating full UI-initiated restore. On API startup it checks the shared active-restore marker and relaunches a pending restore, allowing recovery after the API process restarts mid-operation. `StartAsync`/`StopAsync` otherwise perform no long-running loop.

`StartRestoreAsync(stageId, requestedBy)` requires a `ready` staged package, atomically begins a restore marker, and immediately writes the maintenance fence before scheduling one `RunRestoreAsync` task per restore ID. Package authentication, extraction, schema migration, and credential invalidation have already completed in the separate restore-preparer container. A concurrent duplicate launch returns the same `Lazy<Task>`; the coordinator does not start two restore jobs for one marker.

## Quiesce and install sequence

The background task closes WebSockets, waits for backup/preparation file operations to release the shared backup lock, then waits for the following counters/statuses to clear within the same ten-minute maintenance deadline:

- API request and background-writer counters to reach zero;
- a fresh Worker status reporting `paused` with zero active work;
- a fresh Webhook status reporting `paused` with zero active work.

The Worker/Webhook status freshness and process ID matching are enforced by `IRestoreMaintenanceControl`. The coordinator checks the active restore ID during polling and fails if maintenance was cleared before drain. Poll interval is 500 ms. Timeout fails before installation and leaves the current DB unmodified.

After drain, it calls `RestoreStagedBackup(..., maintenanceConfirmed:true)` with a progress callback that persists safety-backup and install phases. It then reports reload progress, marks completion, and removes the active and maintenance markers. Restored sessions/account links have already been invalidated in the prepared database. Structured logs carry both restore and stage IDs at start/completion, phase updates, quiesce heartbeat, and failures. Any failure is logged with exception and elapsed time, then converted into bounded progress text; a second guarded `FinishRestore(error, ...)` attempt releases maintenance state. If even that fails, an error is logged and the marker may remain for operator recovery.

## Concurrency and lifetime

`running` is a process-local concurrent map keyed by restore ID. The durable marker/status files provide restart recovery and cross-process observation; the coordinator itself does not cancel restore after it starts. The Settings UI persists the restore ID and resumes polling this status after navigation or reload. See [restore operations](../../../operations/MAINTENANCE.md#restore-and-disaster-recovery) for the operator flow.
