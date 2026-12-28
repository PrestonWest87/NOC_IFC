# Code Reference and Documentation Standard

This guide maps the `dev` source tree to its documentation and sets the rules for keeping the two in step. Executable code and tracked configuration are authoritative; a page that disagrees with the code is a documentation defect.

## Backend source

`Documentation/src/` mirrors the seven C# projects under `src/`:

| Source project | Responsibility |
|---|---|
| `NocIfc.Domain` | Domain records and rules with no transport or persistence dependencies. |
| `NocIfc.Application` | Feature use cases and the ports (`Abstractions/`) they depend on. |
| `NocIfc.Infrastructure` | SQLite persistence (raw-SQL stores and the EF Core model/migrations), security, email, backup, and external clients. |
| `NocIfc.Api` | REST/WebSocket transport, request contracts, authentication, and authorization. |
| `NocIfc.Worker` | Registry-driven scheduler host and job execution. |
| `NocIfc.Webhook` | SolarWinds request validation, bounded queue, and persistence host. |
| `NocIfc.FiberGateway` | Stateless host for all ArcGIS fiber SQL Server access, called by the API over loopback HTTP. |
| `NocIfc.Migrator` | One-shot EF migration, Alembic adoption, seeding, offline restore, and the long-running `restore-preparer` mode. |

## Coverage rules

| Source | Where it is documented |
|---|---|
| Hand-written `src/NocIfc.*/**/*.cs` | One page per file at the same path under `Documentation/src/`, same basename with `.md`. |
| `Persistence/EntityFramework/Entities/`, `.../Migrations/` | Scaffolded/generated files: one folder page each ([`Entities/`](src/NocIfc.Infrastructure/Persistence/EntityFramework/Entities/README.md), [`Migrations/`](src/NocIfc.Infrastructure/Persistence/EntityFramework/Migrations/README.md)). |
| `web/src/` files outside the folders below | One page per file at the same path under `Documentation/web/src/`. A module split only for React Fast Refresh may share its partner's page when that page's heading names both (`utils/AuthProvider.tsx` → [`AuthContext.md`](web/src/utils/AuthContext.md)). |
| `web/src/pages/<feature>/` | The owning route page (for example `pages/dashboard/` → [`DashboardPage.md`](web/src/pages/DashboardPage.md)). Its **Source** line links the folder and the page names every file in it. |
| `web/src/pages/admin/`, `web/src/components/ui/`, `web/src/components/widgets/` | One folder `README.md` that names every file. |
| Build/deploy configuration | [`config/`](config/) pages and [Deployment](DEPLOYMENT.md). |
| QA/tests | Excluded from per-file pages by owner direction; tests are local-only and untracked. |

## Contracts and runtime guides

| Source/contract | Guide |
|---|---|
| `contracts/permission_catalog.json` | [Permissions](PERMISSIONS.md) |
| `src/NocIfc.Api/Controllers/` | [API](API.md) |
| `src/NocIfc.Application/Features/FiberIncidents/`, `src/NocIfc.Infrastructure/Integrations/FiberIncidents/`, `src/NocIfc.FiberGateway/`, `src/NocIfc.Application/Features/Settings/FiberNetworkDatabaseSettingsCommands.cs` | [Fiber Incident Console API](API.md#fiber-incident-console-fiber-incidents), [Data Flows](DATA_FLOWS.md#fiber-incident-console), and [Database Schema](DATABASE_SCHEMA.md) |
| `src/NocIfc.Worker/`, `SchedulerSettingsCommands.Registry` | [Scheduler](SCHEDULER.md) |
| `src/NocIfc.Webhook/` | [Webhook](WEBHOOK.md) |
| `src/NocIfc.Application/Abstractions/Llm/`, `src/NocIfc.Application/Intelligence/Preprocessing/`, `src/NocIfc.Infrastructure/Integrations/Llm/` | [LLM Pipeline](LLM_PIPELINE.md) |
| EF model, migrations, `contracts/column_defaults.json` | [Database Schema](DATABASE_SCHEMA.md), [Migration Compatibility](MIGRATION_COMPATIBILITY.md) |
| `src/NocIfc.Migrator/`, backup/restore | [Maintenance](MAINTENANCE.md) |
| `compose.yaml`, `compose.dev-c.yaml`, `deploy/Dockerfile.backend`, `web/Dockerfile` | [Deployment](DEPLOYMENT.md), [config/](config/) |
| `web/src/utils/routeConfig.ts`, `web/src/App.tsx` | [Frontend](FRONTEND.md) |

## Writing rules

1. **Read the code first.** Read the whole source file and its callers before writing or changing its page. Do not carry signatures or defaults over from the retired Python implementation.
2. **Document why behavior matters.** Explain validation boundaries, state transitions, transaction and lock ownership, retry/fallback behavior, permissions and site scope, time-zone semantics, retention, and external side effects. Do not transcribe trivial statements or add line numbers.
3. **Name the observable contract.** Controllers: method/path, required grants, DTO behavior, error status. Persistence/providers: reads, writes, transaction boundaries, bounds, idempotency, failure behavior. UI: state, API calls, and permission checks.
4. **Separate historical from active behavior.** Label migration/backup compatibility and conversion history as such. Never present removed Python files as active source.
5. **Change docs with code.** A source change updates its page and any affected API, schema, scheduler, flow, or operations guide in the same commit.
6. **Protect secrets and customer data.** Use placeholders only. Describe whether a secret is present, never its value.

## Review checklist

- Does every source link resolve to the intended file, and does every source file have an owning page (see coverage rules)?
- Are every public type/action and every non-obvious helper described, with edge cases?
- Are authorization, site scope, body/response limits, persistence, error mapping, and external calls described where they are enforced?
- Do abstraction, implementation, and caller pages link to each other, and do the high-level guides agree with them?
- Do inventory counts (API operations, scheduler jobs, tables, permission keys) match the code?
- Do local Markdown links/anchors and `git diff --check` pass?

The documentation index is [`README.md`](README.md); the latest verification record is [`DOCUMENTATION_AUDIT.md`](DOCUMENTATION_AUDIT.md).
