# `NocIfc.Infrastructure/BackupRestore/SqliteRestoreMaintenanceControl.cs`

**Source:** [`src/NocIfc.Infrastructure/BackupRestore/SqliteRestoreMaintenanceControl.cs`](../../../../src/NocIfc.Infrastructure/BackupRestore/SqliteRestoreMaintenanceControl.cs)

## Cross-process restore marker and local request drain

Implements `IRestoreMaintenanceControl` using sidecar files under `<database-directory>/.restore-control/`, shared through the dev-c data volume. `active-restore.json` is the cross-process maintenance marker; its presence gates API request/background-writer admission and Worker/Webhook intake. API request/writer counters are process-local, protected by one lock, and incremented only when no marker exists. `End*` calls clamp at zero.

`BeginRestore` creates a request ID, stage ID, requester label (max 128 chars), `quiescing` state, and initial 5% progress. It atomically publishes the active marker without overwrite; a competing restore becomes `RestoreInProgressException`. If the first progress write fails, the new marker is removed before rethrow.

## Progress lifecycle

`GetActiveRestore` reads the marker. `UpdateRestore` verifies the same restore ID is still active, atomically writes state/time/message (max 500 chars), retains previous percent/result when omitted, and clamps explicit percent to 0–100. `FinishRestore` writes final state/result, sets 100% only for `complete`, then removes the marker under the local lock. Request progress remains queryable for at most 24 hours by a `Guid`-formatted ID.

JSON is written to a unique sibling temp file, flushed to disk, then moved atomically. Read errors, missing files, and corrupt JSON return `null` to callers so stale/corrupt process state is not treated as an active valid restore request.

## Worker/Webhook coordination status

`PublishWorkerStatus` delegates to process status. `PublishProcessStatus` accepts only `worker` or `webhook`, writes a current restore ID/state/active count and at most 32 job keys. `GetProcessStatus` returns a status only when its restore ID matches and it is no older than ten seconds; otherwise the coordinator treats the process as stale/unreported. Worker/Webhook use this to report `running`, `draining`, or `paused` and to let the API wait for in-flight work to drain.

Control directories/files receive Unix 0700/0600 permissions. This class coordinates file state/counters but does not stop jobs or HTTP requests itself: API middleware/background-writer hooks, `SchedulerWorker`, and `SolarWindsWebhookStatusWorker` must participate. See [restore operations](../../../MAINTENANCE.md#restore-and-disaster-recovery) and [`IRestoreMaintenanceControl`](../../NocIfc.Application/Abstractions/BackupRestore/IRestoreMaintenanceControl.md).
