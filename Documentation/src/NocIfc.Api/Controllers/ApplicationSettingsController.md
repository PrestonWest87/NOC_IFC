# `NocIfc.Api/Controllers/ApplicationSettingsController.cs`

**Source:** [`src/NocIfc.Api/Controllers/ApplicationSettingsController.cs`](../../../../src/NocIfc.Api/Controllers/ApplicationSettingsController.cs)

## Route and shared access

Controller base `/api/v1/application-settings`; all actions require the Settings & Admin page and `tab.admin.application`.

| Route | Additional grant | Use case |
|---|---|---|
| `GET /` | None | Global application defaults/failed-login settings. |
| `PUT /` | `settings.application.manage` | Validated global settings update. |
| `GET /risk-scoring` | None beyond tab | Read risk scoring controls. |
| `PUT /risk-scoring` | `risk.scoring.manage` | Update risk mode/baselines/overrides. |
| `GET /integrations` | `settings.application.manage` | Read notification destinations, crime alert contacts, SAP status feed, and source metadata. |
| `PUT /integrations` | `settings.application.manage` | Persist integration overrides and audit changed field names. |
| `GET /fiber-network-database` | None beyond page/tab | Read SQL Server connection, configured point/cable tables, and password-configured flag; never returns the password. |
| `PUT /fiber-network-database/connection` | `settings.application.manage` | Save SQL Server target and optional write-only SQL password. |
| `POST /fiber-network-database/test-connection` | `settings.application.manage` | Test saved credentials with `SELECT 1`. |
| `POST /fiber-network-database/discover-columns` | `settings.application.manage` | Read `INFORMATION_SCHEMA.COLUMNS` for a manually entered schema/table. |
| `PUT /fiber-network-database/tables` | `settings.application.manage` | Validate and persist point/cable table role mappings and optional selected columns. |
| `GET /scheduler` | None beyond tab | Read persisted schedules merged with registry defaults. |
| `PATCH /scheduler/jobs/{jobKey}` | `settings.scheduler.manage` | Validate/persist one schedule revision. |

The API maps records to explicit DTOs rather than returning storage objects. Update routes map argument/range errors to 400; schedule changes include actor username/ID from the authenticated request. Empty Global/Risk records use compatibility-shaped empty objects. Missing user context is defensively mapped to structured 401, though middleware normally intercepts it first.

See [Application Settings API](../../../reference/API.md), [permissions](../../../administration/PERMISSIONS.md), and [`SchedulerSettingsCommands`](../../NocIfc.Application/Features/Settings/SchedulerSettingsCommands.md).
