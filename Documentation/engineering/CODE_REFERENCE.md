# Code Reference

This guide maps the `dev` source tree to its documentation. Executable code and tracked configuration are authoritative; a page that disagrees with the code is a documentation defect. Writing and review rules are in the [Documentation Standard](DOCUMENTATION_STANDARD.md).

## Backend source

`Documentation/src/` mirrors the eight C# projects under `src/`:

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
| `Persistence/EntityFramework/Entities/`, `.../Migrations/` | Scaffolded/generated files: one folder page each ([`Entities/`](../src/NocIfc.Infrastructure/Persistence/EntityFramework/Entities/README.md), [`Migrations/`](../src/NocIfc.Infrastructure/Persistence/EntityFramework/Migrations/README.md)). |
| `web/src/` TypeScript, JavaScript, and CSS files outside the folders below | One page per file at the same path under `Documentation/web/src/`. A module split only for React Fast Refresh may share its partner's page when that page's heading names both (`utils/AuthProvider.tsx` → [`AuthContext.md`](../web/src/utils/AuthContext.md)); `vite-env.d.ts` maps to [`vite-env.md`](../web/src/vite-env.md). |
| `web/src/pages/<feature>/` | The owning route page (for example `pages/dashboard/` → [`DashboardPage.md`](../web/src/pages/DashboardPage.md)). Its **Source** line links the folder and names every file in it. |
| `web/src/pages/admin/`, `web/src/components/ui/`, `web/src/components/widgets/` | One folder `README.md` that names every file. |
| Build/deploy configuration | [`config/`](../config) pages and [Deployment](../operations/DEPLOYMENT.md). |
| Tests | Tracked C# tests under `qa/` are excluded from per-file pages. Local-only, untracked tests under `tests/` are also excluded and must not be staged or re-added unless requested. |

## Contracts and runtime guides

| Source/contract | Guide |
|---|---|
| `contracts/permission_catalog.json` | [Permissions](../administration/PERMISSIONS.md) |
| `src/NocIfc.Api/Controllers/` | [API](../reference/API.md) |
| `src/NocIfc.Application/Features/FiberIncidents/`, `src/NocIfc.Infrastructure/Integrations/FiberIncidents/`, `src/NocIfc.FiberGateway/`, `src/NocIfc.Application/Features/Settings/FiberNetworkDatabaseSettingsCommands.cs` | [Fiber Incident Console API](../reference/API.md#fiber-incident-console-fiber-incidents), [Data Flows](../architecture/DATA_FLOWS.md#fiber-incident-console), and [Database Schema](../reference/DATABASE_SCHEMA.md) |
| `src/NocIfc.Worker/`, `SchedulerSettingsCommands.Registry` | [Scheduler](../reference/SCHEDULER.md) |
| `src/NocIfc.Webhook/` | [Webhook](../operations/WEBHOOK.md) |
| `src/NocIfc.Application/Abstractions/Llm/`, `src/NocIfc.Application/Intelligence/Preprocessing/`, `src/NocIfc.Infrastructure/Integrations/Llm/` | [LLM Pipeline](../architecture/LLM_PIPELINE.md) |
| EF model, migrations, `contracts/column_defaults.json` | [Database Schema](../reference/DATABASE_SCHEMA.md), [Migration Compatibility](../reference/MIGRATION_COMPATIBILITY.md) |
| `src/NocIfc.Migrator/`, backup/restore | [Maintenance](../operations/MAINTENANCE.md) |
| `compose.yaml`, `compose.dev-c.yaml`, `deploy/Dockerfile.backend`, `web/Dockerfile` | [Deployment](../operations/DEPLOYMENT.md), [config/](../config) |
| `web/src/utils/routeConfig.ts`, `web/src/App.tsx` | [Frontend](../architecture/FRONTEND.md) |

## Source-page expectations

Each source page should explain the file's responsibility and observable behavior. Describe important validation, state changes, permissions, bounds, errors, persistence, provider calls, and links to callers. Do not copy trivial code or include line numbers.

Read the source and relevant callers before changing a page. Keep current behavior separate from migration history. Use placeholders for secrets and customer data.

## Review checklist

- Does every source link resolve to the intended file, and does every source file have an owning page (see coverage rules)?
- Are every public type/action and every non-obvious helper described, with edge cases?
- Are authorization, site scope, body/response limits, persistence, error mapping, and external calls described where they are enforced?
- Do abstraction, implementation, and caller pages link to each other, and do the high-level guides agree with them?
- Do inventory counts (API operations, scheduler jobs, tables, permission keys) match the code?
- Does `node scripts/check-documentation.mjs` pass?
- Does `git diff --check` pass?

The documentation index is [`README.md`](../README.md); the writing requirements are in [`DOCUMENTATION_STANDARD.md`](DOCUMENTATION_STANDARD.md), and the latest verification record is [`DOCUMENTATION_AUDIT.md`](DOCUMENTATION_AUDIT.md).
