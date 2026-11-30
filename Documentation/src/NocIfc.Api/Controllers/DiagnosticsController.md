# `NocIfc.Api/Controllers/DiagnosticsController.cs`

**Source:** [`src/NocIfc.Api/Controllers/DiagnosticsController.cs`](../../../../src/NocIfc.Api/Controllers/DiagnosticsController.cs)

## Health and readiness

`GET /health` is liveness-only and returns `{status:"ok", ws_clients}`; it does not query SQLite or require migration head. `GET /ready` returns 503 while restore maintenance is active; otherwise it requires a successful SQLite query and exactly the supported Alembic revision. Readiness failures are logged and return a generic `database unavailable` detail; the exact migration head is logged separately.

These routes are outside `/api/v1` and excluded from session request counters/restore API gate handling. The webhook process exposes its own liveness route. See [deployment health checks](../../../DEPLOYMENT.md) and [`SqliteReadinessProbe`](../../NocIfc.Infrastructure/Persistence/Sqlite/SqliteReadinessProbe.md).
