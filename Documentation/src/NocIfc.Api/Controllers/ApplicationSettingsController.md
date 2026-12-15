# `NocIfc.Api/Controllers/ApplicationSettingsController.cs`

**Source:** [`src/NocIfc.Api/Controllers/ApplicationSettingsController.cs`](../../../../src/NocIfc.Api/Controllers/ApplicationSettingsController.cs)

## Route and shared access

Controller base `/api/v1/application-settings`; all actions require the Settings & Admin page and `Tab: Settings -> Application Settings`.

| Route | Additional grant | Use case |
|---|---|---|
| `GET /` | None | Global application defaults/failed-login settings. |
| `PUT /` | `Action: Manage Application Settings` | Validated global settings update. |
| `GET /risk-scoring` | None beyond tab | Read risk scoring controls. |
| `PUT /risk-scoring` | `Action: Adjust Risk Scoring Overrides` | Update risk mode/baselines/overrides. |
| `GET /integrations` | `Action: Manage Application Settings` | Read notification/Elastic integration values and source metadata. |
| `PUT /integrations` | `Action: Manage Application Settings` | Persist integration overrides and audit changed field names. |
| `GET /gis-links` | None beyond page/tab | Read configured GIS mappings, derived enablement, sanitized process status, and credential-configured flag. |
| `PUT /gis-links` | `Action: Manage Application Settings` | Validate/persist per-link mappings and the shared write-only credential; makes no GIS request. |
| `GET /scheduler` | None beyond tab | Read persisted schedules merged with registry defaults. |
| `PATCH /scheduler/jobs/{jobKey}` | `Action: Manage Scheduler Settings` | Validate/persist one schedule revision. |

The API maps records to explicit DTOs rather than returning storage objects. Update routes map argument/range errors to 400; schedule changes include actor username/ID from the authenticated request. Empty Global/Risk records use compatibility-shaped empty objects. Missing user context is defensively mapped to structured 401, though middleware normally intercepts it first.

See [Application Settings API](../../../API.md), [permissions](../../../PERMISSIONS.md), and [`SchedulerSettingsCommands`](../../NocIfc.Application/Features/Settings/SchedulerSettingsCommands.md).
