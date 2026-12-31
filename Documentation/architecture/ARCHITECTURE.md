# Active Architecture — `dev`

This page describes the code and deployment that are active on `dev`. The former Python API, scheduler, webhook, and service layer are not runtime components on this branch. Historical migration files and non-runtime utilities may still use Python.

## Runtime shape

The application has three long-running backend hosts: API, Worker, and Webhook. The Fiber Gateway and Migrator run as supporting processes. The backend projects share the Domain, Application, and Infrastructure layers and one SQLite database; the API, Worker, and Webhook do not call one another over HTTP.

| Host | Project | Responsibility | Container port |
|---|---|---|---:|
| API | `src/NocIfc.Api/` | MVC REST controllers, authentication/authorization middleware, and `/ws` | 8101 |
| Worker | `src/NocIfc.Worker/` | Persisted scheduler registry, job execution, ingestion, reporting, email queue, maintenance, and escalation | — |
| Webhook | `src/NocIfc.Webhook/` | SolarWinds request validation, bounded in-memory queue, and persistence | 8100 |
| Fiber gateway | `src/NocIfc.FiberGateway/` | The only process that connects to the ArcGIS fiber SQL Server: route tracing, map layer, connection test, column discovery, topology diagnostics. Stateless; shares the API container's network and listens on loopback | 8103 (loopback) |
| Migrator | `src/NocIfc.Migrator/` | One-shot EF migration/adoption and seeding before the other hosts start; offline restore | — |
| Web | `web/` | Existing React/Vite application, production Nginx image, and optional Vite HMR | 5173 |

`compose.yaml` includes `compose.dev-c.yaml` (a retained filename). On `main`, the Compose project is `noc_ifc`, with database and backups under `./data`; host ports are 8101 (API), 8100 (webhook), 8501 (web), and 5173 (Vite HMR). Use `./compose-main.sh` so a stale dev `COMPOSE_PROJECT_NAME` in `.env` cannot select `noc-ifc-dev`. The `dev` branch remains isolated under `noc-ifc-dev`, `./data-dev`, and ports 8102/8099/8503/5174. Nginx and Vite reach the API through the host-gateway route on Docker's built-in `bridge` network.

## Code boundaries

```text
Browser
  ├─ HTTP /api/v1/* and WebSocket /ws ──> NocIfc.Api
  └─ UI assets ─────────────────────────> React + Nginx/Vite

SolarWinds ──> NocIfc.Webhook ──┐
                                ├──> shared SQLite file in ./data-dev (dev)
NocIfc.Worker ──────────────────┘

NocIfc.Api ── HTTP 127.0.0.1:8103 + token ──> NocIfc.FiberGateway ── read-only SQL ──> ArcGIS fiber SQL Server
```

- `NocIfc.Domain` holds domain records and rules without transport or persistence dependencies.
- `NocIfc.Application` owns feature use cases and narrow ports. Controllers and jobs call these shared use cases.
- `NocIfc.Infrastructure` implements SQLite persistence and external provider clients.
- `NocIfc.Api`, `NocIfc.Worker`, `NocIfc.Webhook`, `NocIfc.FiberGateway`, and `NocIfc.Migrator` are composition roots and transport/host adapters.
- `NocIfc.FiberGateway` holds the SQL Server client and the fiber SQL code. It has no database or data volume: the API's `FiberGatewayClient` sends the saved settings and the `FIBER_GATEWAY_TOKEN` with each request. Other hosts do not reference `Microsoft.Data.SqlClient`.
- `web/src/` contains the retained React client. The backend conversion does not replace the UI architecture.

## Startup and database lifecycle

EF Core migrations are the single schema authority. The one-shot `migrate` service (`NocIfc.Migrator`) creates, adopts (Alembic `20261125_0025`), or migrates the SQLite file and seeds defaults. A separate long-running `restore-preparer` service uses the same migrator image to prepare queued backup packages on the shared data volume. Compose starts the API, Worker, Webhook, and restore-preparer only after startup migration succeeds. The hosts' readiness checks require the latest EF migration.

All C# hosts use `SqliteConnectionFactory` with the same `DATABASE_URL`. Full database snapshots use SQLite's online backup API and are encrypted with AES-256-GCM. Uploads are staged by the API, prepared by the isolated restore-preparer, then explicitly installed by the API coordinator after it publishes the global restore notice, quiesces writers, and creates a pre-restore snapshot. Installation is an atomic rename with rollback sidecars. The offline `NocIfc.Migrator restore` command remains the host-only fallback.

## API and authorization

The API uses MVC controllers grouped by feature and `[ApiController]` validation adapted to the legacy 422 response shape. `SessionAuthenticationMiddleware` resolves database-backed session tokens before protected `/api/v1` routes. Optional single-tenant Microsoft Entra sign-in uses the ASP.NET OpenID Connect authorization-code flow; a short-lived hashed handoff plus a per-browser HttpOnly cookie is exchanged for the same database-backed session, and first-time links require the existing local password. Entra configuration is read at API startup from the Auth settings row or environment fallbacks; database-managed values require an API restart after edits. Controller filters enforce page, tab, action, and site-type permissions; the shared catalog is `contracts/permission_catalog.json`.

The authenticated WebSocket is `/ws`. It checks AIOps Active Board permission at connection time and revalidates the session and grants while connected. The browser currently passes its session token in the query string for the WebSocket handshake; operators must account for URL logging in the surrounding proxy configuration.

The OpenAPI schema is generated from the currently registered C# controllers. The historical route comparison against Python is a one-time conversion record; its comparator was removed with the retired Python tooling.

## Worker scheduling

`SchedulerSettingsCommands.Registry` defines 22 jobs, their defaults, bounds, Central-time schedules, startup-run behavior, and whether they can be disabled. `SchedulerWorker` reloads persisted revisions every 30 seconds, submits jobs through `ScheduledJobExecutor`, prevents same-job overlap, staggers startup groups, and pauses scheduling during restore maintenance.

See [Scheduler](../reference/SCHEDULER.md) for the registry table and execution details, and [Escalation](../reference/ESCALATION.md) for tiered ticket/page policy.

## SolarWinds ingress

The webhook host bounds payload size and validates configured HMAC/timestamp headers before queueing. It normalizes SolarWinds fields, writes the alert and timeline entry to SQLite, and reports readiness/restore status. The queue is process-local and bounded; a process restart can discard accepted, not-yet-persisted messages. See [Webhook](../operations/WEBHOOK.md) for the transport contract and current signing behavior.

## External integrations and data flow

The Worker polls RSS feeds, CISA KEV, Microsoft/cloud status, crime, NWS/SPC/USGS/wildfire sources, and telemetry. The API and Worker share provider-aware LLM and email implementations through `NocIfc.Infrastructure`. Saved source values and database overrides are resolved centrally; secrets are written through settings APIs and are not returned in normal settings reads.

Fiber Incident Console adds incident-scoped SQLite snapshots, a three-second active-board query, a viewport-scoped roadless fiber map, company-grouped Operational Email updates, and closure/KMZ archives. Application Settings holds a separate SQL Server connection and per-table ICM mappings; a dedicated read-only client uses SQL Authentication, TLS certificate validation, and parameterized metadata/SELECT queries only. Runtime network reads remain fail-closed until the actual geometry and topology mappings are validated from the configured schema.

See [Data Flows](DATA_FLOWS.md), [Trigger and Action Flows](TRIGGER_ACTION_FLOWS.md), and the source-mirrored pages under `Documentation/src/` for the detailed callers and side effects.

## Native compute decision

There is no C++ project or native runtime dependency on `dev`. C++ remains optional until representative C# profiles identify a CPU bottleneck and a native benchmark demonstrates a material improvement. No performance baseline or C++ benchmark is currently recorded.
