# `NocIfc.Api/Controllers/DiagnosticsController.cs`

**Source:** [`src/NocIfc.Api/Controllers/DiagnosticsController.cs`](../../../../src/NocIfc.Api/Controllers/DiagnosticsController.cs)

## Health and readiness

`GET /health` is liveness-only and returns `{status:"ok", ws_clients}`; it does not query SQLite or check the migration. `GET /ready` returns 503 while restore maintenance is active; otherwise it requires the database to be at the latest EF migration this build contains. Readiness failures are logged and return a generic `database unavailable` detail; the expected migration ID is logged separately with a hint to run `NocIfc.Migrator`.

These routes are outside `/api/v1` and excluded from session request counters/restore API gate handling. The webhook process exposes its own liveness route. See [deployment health checks](../../../operations/DEPLOYMENT.md) and [`SqliteReadinessProbe`](../../NocIfc.Infrastructure/Persistence/Sqlite/SqliteReadinessProbe.md).
