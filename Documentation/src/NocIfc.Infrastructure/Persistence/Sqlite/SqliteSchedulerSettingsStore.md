# `NocIfc.Infrastructure/Persistence/Sqlite/SqliteSchedulerSettingsStore.cs`

**Source:** [`src/NocIfc.Infrastructure/Persistence/Sqlite/SqliteSchedulerSettingsStore.cs`](../../../../../src/NocIfc.Infrastructure/Persistence/Sqlite/SqliteSchedulerSettingsStore.cs)

## Snapshot and revision model

Implements `ISchedulerSettingsStore`. `GetAsync` reads `scheduler_revision`/`scheduler_applied_revision` from `system_config` and all `scheduler_job_config` rows into a key-indexed snapshot. Missing jobs are omitted; registry defaults are merged by application code. Stored update time is normalized to an invariant timestamp representation where parseable.

## Save transaction

`SaveAsync` ensures a config row exists, increments the global scheduler revision, upserts one job schedule, and writes an audit event containing job key, schedule fields, and new revision—all inside one transaction. `updated_by` is truncated to 128 characters; missing timezone is persisted as `America/Chicago`. The store does not validate the job key or schedule bounds; `SchedulerSettingsCommands` validates against the registry before calling it.

`MarkAppliedAsync(revision)` monotonically advances `scheduler_applied_revision` using `MAX`, but only while the stored revision is at least the supplied one. The worker polls every 30 seconds, applies the new snapshot, then marks it applied. This separates requested schedule revision from runtime adoption and supports diagnostics without claiming a stale revision is active.

See [`SchedulerSettingsCommands`](../../../NocIfc.Application/Features/Settings/SchedulerSettingsCommands.md), [`SchedulerWorker`](../../../NocIfc.Worker/SchedulerWorker.md), and [scheduler operations](../../../../reference/SCHEDULER.md).
