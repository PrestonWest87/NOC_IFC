# Active Architecture — `main`

This page describes the code and deployment that are active on `main` (v3.0.0). The old Python API, scheduler, webhook, and service layer are not runtime components on this branch. No Python remains in the repository.

## Runtime shape

The system is a modular C# monolith split into three process hosts. They share the Domain, Application, and Infrastructure projects and one SQLite database; the hosts do not call one another over HTTP.

| Host | Project | Responsibility | Container port |
|---|---|---|---:|
| API | `src/NocIfc.Api/` | MVC REST controllers, authentication/authorization middleware, and `/ws` | 8101 |
| Worker | `src/NocIfc.Worker/` | Persisted scheduler registry, job execution, ingestion, reporting, email queue, maintenance, and escalation | — |
| Webhook | `src/NocIfc.Webhook/` | SolarWinds request validation, bounded in-memory queue, and persistence | 8100 |
| Migrator | `src/NocIfc.Migrator/` | One-shot EF migration/adoption and seeding before the other hosts start; offline restore | — |
| Web | `web/` | Existing React/Vite application, production Nginx image, and optional Vite HMR | 5173 |

`compose.yaml` includes the legacy-named `compose.dev-c.yaml`, whose `main` configuration preserves v2.0.0-final's project name `noc_ifc`, database and backup path `./data`, and host ports 8101 (API), 8100 (webhook), 8501 (web), and 5173 (Vite HMR). Nginx and Vite reach the API through the `noc-ifc-api` host-gateway alias on Docker's built-in `bridge` network. The `dev` branch retains its isolated data directory and shifted ports.

## Code boundaries

```text
Browser
  ├─ HTTP /api/v1/* and WebSocket /ws ──> NocIfc.Api
  └─ UI assets ─────────────────────────> React + Nginx/Vite

SolarWinds ──> NocIfc.Webhook ──┐
                                ├──> shared SQLite file in ./data
NocIfc.Worker ──────────────────┘
```

- `NocIfc.Domain` holds domain records and rules without transport or persistence dependencies.
- `NocIfc.Application` owns feature use cases and narrow ports. Controllers and jobs call these shared use cases.
- `NocIfc.Infrastructure` implements SQLite persistence and external provider clients.
- `NocIfc.Api`, `NocIfc.Worker`, `NocIfc.Webhook`, and `NocIfc.Migrator` are composition roots and transport/host adapters.
- `web/src/` contains the retained React client. The backend conversion does not replace the UI architecture.

## Startup and database lifecycle

EF Core migrations are the single schema authority. The one-shot `migrate` service (`NocIfc.Migrator`) creates, adopts (Alembic `20261125_0025`), or migrates the SQLite file and seeds defaults. A separate long-running `restore-preparer` service uses the same migrator image to prepare queued backup packages on the shared data volume. Compose starts the API, Worker, Webhook, and restore-preparer only after startup migration succeeds. The hosts' readiness checks require the latest EF migration.

All C# hosts use `SqliteConnectionFactory` with the same `DATABASE_URL`. Full database snapshots use SQLite's online backup API and are encrypted with AES-256-GCM. Uploads are staged by the API, prepared by the isolated restore-preparer, then explicitly installed by the API coordinator after it publishes the global restore notice, quiesces writers, and creates a pre-restore snapshot. Installation is an atomic rename with rollback sidecars. The offline `NocIfc.Migrator restore` command remains the host-only fallback.

## API and authorization

The API uses MVC controllers grouped by feature and `[ApiController]` validation adapted to the legacy 422 response shape. `SessionAuthenticationMiddleware` resolves database-backed session tokens before protected `/api/v1` routes. Controller filters enforce page, tab, action, and site-type permissions; the shared catalog is `contracts/permission_catalog.json`.

The authenticated WebSocket is `/ws`. It checks AIOps Active Board permission at connection time and revalidates the session and grants while connected. The browser currently passes its session token in the query string for the WebSocket handshake; operators must account for URL logging in the surrounding proxy configuration.

The controllers declare 252 HTTP operations (250 under `/api/v1` plus `/health` and `/ready`); [API](API.md) lists each one. Compared with the Python API, only the five classifier/feedback operations were retired; later operations were added for features built after the conversion.

## Worker scheduling

`SchedulerSettingsCommands.Registry` defines 22 jobs, their defaults, bounds, Central-time schedules, startup-run behavior, and whether they can be disabled. `SchedulerWorker` reloads persisted revisions every 30 seconds, submits jobs through `ScheduledJobExecutor`, prevents same-job overlap, staggers startup groups, and pauses scheduling during restore maintenance.

See [Scheduler](SCHEDULER.md) for the registry table and execution details, and [Escalation](ESCALATION.md) for tiered ticket/page policy.

## SolarWinds ingress

The webhook host bounds payload size and validates configured HMAC/timestamp headers before queueing. It normalizes SolarWinds fields, writes the alert and timeline entry to SQLite, and reports readiness/restore status. The queue is process-local and bounded; a process restart can discard accepted, not-yet-persisted messages. See [Webhook](WEBHOOK.md) for the transport contract and current signing behavior.

## External integrations and data flow

The Worker polls RSS feeds, CISA KEV, Microsoft/cloud status, crime, NWS/SPC/USGS/wildfire sources, telemetry, and Elastic. The API and Worker share provider-aware LLM and email implementations through `NocIfc.Infrastructure`. Saved source values and database overrides are resolved centrally; secrets are written through settings APIs and are not returned in normal settings reads.

See [Data Flows](DATA_FLOWS.md), [Trigger and Action Flows](TRIGGER_ACTION_FLOWS.md), and the source-mirrored pages under `Documentation/src/` for the detailed callers and side effects.

## Native compute decision

There is no C++ project or native runtime dependency on `main`. C++ remains optional until representative C# profiles identify a CPU bottleneck and a native benchmark demonstrates a material improvement. No performance baseline or C++ benchmark is currently recorded.
