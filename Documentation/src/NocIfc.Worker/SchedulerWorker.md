# `NocIfc.Worker/SchedulerWorker.cs`

**Source:** [`src/NocIfc.Worker/SchedulerWorker.cs`](../../../src/NocIfc.Worker/SchedulerWorker.cs)

## Runtime role

`SchedulerWorker` is the hosted scheduler loop. It is the only process responsible for executing registry-managed recurring jobs; job logic itself is delegated to application use cases by [`ScheduledJobExecutor`](ScheduledJobExecutor.md).

## Startup and readiness

- It publishes `starting` and waits in two-second intervals for `SqliteReadinessProbe` to succeed. Probe errors are logged and retried; host cancellation exits the wait.
- Before scheduling, it verifies every `SchedulerSettingsCommands.Registry` key has an executor handler. A mismatch is fatal so a configured job cannot silently be skipped.
- On the first settings snapshot, enabled jobs marked `StartupRun` are scheduled immediately or in four ordered groups, separated by 30 seconds. The groups spread high-volume source calls and report generation rather than starting all work simultaneously.

## Runtime settings and due-job rules

The loop checks every 500 ms and polls persisted settings every 30 seconds. `ReloadSettingsAsync` creates an async DI scope, reads the current revision, applies changed job schedules, and marks a revision applied only after the snapshot is loaded. Disabled jobs have no next run; registry entries that cannot be disabled are forced enabled defensively. A schedule change recalculates its next UTC occurrence through `SchedulerScheduleClock`; unchanged schedules retain their existing in-flight job state.

Each job key has at most one running task. A successful start advances the next scheduled time; a job already running is not started a second time. Startup runs are consumed only after a start succeeds. Runtime exceptions are logged per job and do not terminate the hosted service: `ScheduledJobUnsuccessfulException` (a job reported an explained failure, such as AI being disabled) and external-service errors (`HttpRequestException`, `TimeoutException`, `TaskCanceledException` outside shutdown) are one-line warnings, and anything else is an error with its stack trace; host cancellation is allowed to unwind and awaited jobs are joined during shutdown.

## Restore coordination

When a restore request is active or `IRestoreMaintenanceControl.MaintenanceRequested` is set, the scheduler stops starting jobs and reports `paused` or `draining` based on active jobs/settings reads. This also keeps jobs from starting while the API waits for backup/preparation file operations to finish. Once the restore markers clear, it reloads settings and re-arms any startup runs that had not started. `PublishStatus` reports active job keys and settings reads to the shared restore coordinator; status-publication errors are warnings and do not stop scheduling.

## State and limits

Running tasks, startup deadlines, loaded schedules, and the settings revision are process-local. Persisted schedules remain authoritative and are reloaded after restart. A job that has already started is not forcibly cancelled when its schedule is disabled; it completes or responds to host cancellation. There is no cross-Worker lease in this class, so deployment topology must keep one active scheduler process for a shared database.

## Related code

- [Scheduler schedule clock](../NocIfc.Application/Features/Settings/SchedulerScheduleClock.md) defines recurrence and Central-time/DST behavior.
- [Worker composition](Program.md) registers job dependencies and hosted services.
- [Scheduler guide](../../SCHEDULER.md) lists all 21 supported jobs and operational defaults.
