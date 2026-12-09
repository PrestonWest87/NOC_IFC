# `NocIfc.Api/Controllers/DangerZoneController.cs`

**Source:** [`src/NocIfc.Api/Controllers/DangerZoneController.cs`](../../../../src/NocIfc.Api/Controllers/DangerZoneController.cs)

## Administrator-only operations

Route base `/api/v1/admin`; class-level `RequireAdministrator` protects each action.

- `DELETE /record?model_name=...&record_id=...` deletes one record from a fixed application allowlist; invalid model returns 400.
- `POST /nuke` accepts an optional JSON array of table names, requires strings, and clears only store-allowlisted tables. Invalid types/tables return 422. The acting administrator is passed to the store so Resource Management returns-to-home-base are audited. A successful clear broadcasts a WebSocket refresh.
- `POST /nuke/crime` clears crime data.
- `POST /nuke/weather` clears weather cache/hazard data and resets site risk indicators.
- `POST /maintenance` manually runs database retention/optimization.
- `GET /maintenance/last-run` returns the latest run record (start/finish, status, error, database size before/after, rows deleted per table).

The controller does not accept arbitrary SQL. Table allowlists and transaction behavior live in `SqliteDangerZoneStore`; scheduled database maintenance invokes the same application use case. Destructive/full restore actions are separately exposed by Backup & Restore, not this controller. See [Danger Zone API](../../../API.md) and [data retention](../../../MAINTENANCE.md).
