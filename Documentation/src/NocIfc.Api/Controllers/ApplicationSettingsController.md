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
| `GET /integrations` | `settings.application.manage` | Read notification/Elastic integration values and source metadata. |
| `PUT /integrations` | `settings.application.manage` | Persist integration overrides and audit changed field names. |
| `GET /gis-links` | None beyond page/tab | Read configured GIS mappings, derived enablement, sanitized process status, and credential-configured flag. |
| `PUT /gis-links` | `settings.application.manage` | Validate/persist per-link mappings and the shared write-only credential; makes no GIS request. |
| `GET /scheduler` | None beyond tab | Read persisted schedules merged with registry defaults. |
| `PATCH /scheduler/jobs/{jobKey}` | `settings.scheduler.manage` | Validate/persist one schedule revision. |

The API maps records to explicit DTOs rather than returning storage objects. Update routes map argument/range errors to 400; schedule changes include actor username/ID from the authenticated request. Empty Global/Risk records use compatibility-shaped empty objects. Missing user context is defensively mapped to structured 401, though middleware normally intercepts it first.

See [Application Settings API](../../../API.md), [permissions](../../../PERMISSIONS.md), and [`SchedulerSettingsCommands`](../../NocIfc.Application/Features/Settings/SchedulerSettingsCommands.md).
