# `NocIfc.Api/Contracts/SchedulerSettingsContracts.cs`

**Source:** [`src/NocIfc.Api/Contracts/SchedulerSettingsContracts.cs`](../../../../src/NocIfc.Api/Contracts/SchedulerSettingsContracts.cs)

## Schedule body and response mapping

`SchedulerUpdateRequest` permits only a nested `schedule` object and rejects unknown top-level properties. The nested extension-data object explicitly whitelists `schedule_type`, `every_value`, `unit`, `run_at`, `weekday`, `timezone`, and `enabled`; each value is type-checked as string/integer/boolean or null before conversion to `SchedulerScheduleUpdate`.

Response types map one schedule, one registry job's label/description/bounds/can-disable/startup policy/update metadata, a revision/applied-revision job snapshot, and a save result. The request contract does not validate job-specific range/type combinations; `SchedulerSettingsCommands` checks the canonical registry and non-disableable safety jobs. See [scheduler API](../../../reference/API.md).
