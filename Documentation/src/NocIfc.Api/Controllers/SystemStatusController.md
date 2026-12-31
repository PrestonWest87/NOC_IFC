# `NocIfc.Api/Controllers/SystemStatusController.cs`

**Source:** [`src/NocIfc.Api/Controllers/SystemStatusController.cs`](../../../../src/NocIfc.Api/Controllers/SystemStatusController.cs)

## Purpose

Platform health for the frontend status bar and backup marquee ([`useSystemStatus`](../../../web/src/hooks/useSystemStatus.md)), and the AI/email switches that let pages disable actions that would fail.

## `GET /api/v1/system/status`

Requires a signed-in session (enforced by [`SessionAuthenticationMiddleware`](../Middleware/SessionAuthenticationMiddleware.md)); there is no page or action grant. The response is assembled from independent probes, so one failing probe does not fail the request:

| Field | Source | On failure |
|---|---|---|
| `checked_at` | Server UTC time | — |
| `maintenance` | `IRestoreMaintenanceControl.MaintenanceRequested` | — |
| `database` | `SqliteReadinessProbe.IsReadyAsync` → `ok` / `unavailable` | Exception logged; `unavailable` |
| `worker`, `webhook` | Latest heartbeat from `IRestoreMaintenanceControl.GetLatestProcessStatus`, shaped by `Describe` | — |
| `websocket_clients` | `AiopsWebSocketHub.Count` | — |
| `backup` | `IBackupManager.GetActiveBackup()` → `{kind, started_at}` or `null` | `IOException`/`UnauthorizedAccessException` logged; `null` |
| `ai_enabled`, `email_enabled` | `IAiSmtpSettingsStore` (`IsActive`, `SmtpEnabled`); read only when the database is ready | Exception logged; `null` |

`null` for `ai_enabled`/`email_enabled` means unknown; the frontend then leaves actions enabled rather than blocking work on a transient read failure.

## `Describe` and `ProcessHealth`

`Describe(status, now)` maps a heartbeat to `ProcessHealth(status, state, updated_at)`:

- `unknown` — the process has never published a heartbeat.
- `stale` — the last heartbeat is older than `StaleAfter` (30 s). The Worker publishes every 2 s and the Webhook every 5 s, so 30 s tolerates GC pauses and slow disks without flapping.
- `ok` — fresh and `state == "running"`.
- `paused` — fresh but draining or paused for a restore.

Staleness is checked first, so a process that stopped while paused reports `stale`, not `paused`.

See [API: system status](../../../reference/API.md#get-apiv1systemstatus).
