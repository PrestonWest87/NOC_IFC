# Code Reference

This guide maps the active `dev` source tree to its per-file documentation. It does not duplicate every implementation statement; source pages explain contracts, behavior, invariants, side effects, and related callers while linking to the executable source.

## Backend source

`Documentation/src/` mirrors the seven C# projects under `src/`:

| Source project | Responsibility |
|---|---|
| `NocIfc.Domain` | Domain types and rules. |
| `NocIfc.Application` | Use cases and application ports. |
| `NocIfc.Infrastructure` | SQLite persistence, security, email, backup, and external clients. |
| `NocIfc.Api` | REST/WebSocket transport, request contracts, authentication, and authorization. |
| `NocIfc.Worker` | Scheduler host and job execution. |
| `NocIfc.Webhook` | SolarWinds host and message processing. |
| `NocIfc.Migrator` | One-shot EF migration, Alembic adoption, seeding, offline restore, and the staged restore-preparer worker. |

Each tracked `src/NocIfc.*/*.cs` file has a corresponding Markdown page with the same project and subdirectory path under `Documentation/src/`.

Scaffolded EF entity classes and generated migration files are documented per folder ([`Entities/`](src/NocIfc.Infrastructure/Persistence/EntityFramework/Entities/README.md), [`Migrations/`](src/NocIfc.Infrastructure/Persistence/EntityFramework/Migrations/README.md)). QA/tests are excluded; [Maintenance](MAINTENANCE.md) and [Migration Compatibility](MIGRATION_COMPATIBILITY.md) document the schema workflow.

## Frontend source

`Documentation/web/src/` mirrors the existing React/Vite source tree. Pages document the current route component, its API calls, permission checks, and state updates. Components and utilities document their props/contracts and key UI behavior. See [Frontend](FRONTEND.md) for cross-page routing and application state.

## Contracts and runtime guides

| Source/contract | Guide |
|---|---|
| `contracts/permission_catalog.json` | [Permissions](PERMISSIONS.md) |
| `src/NocIfc.Api/Controllers/` | [API](API.md) |
| `src/NocIfc.Application/Features/FiberIncidents/`, `src/NocIfc.Infrastructure/Integrations/FiberIncidents/` | [Fiber Incident Console API](API.md#fiber-incident-console-fiber-incidents), [Data Flows](DATA_FLOWS.md#fiber-incident-console), and [Database Schema](DATABASE_SCHEMA.md) |
| `src/NocIfc.Worker/` | [Scheduler](SCHEDULER.md) |
| `src/NocIfc.Webhook/` | [Webhook](WEBHOOK.md) |
| SQLite migrations and schema | [Database Schema](DATABASE_SCHEMA.md), [Migration Compatibility](MIGRATION_COMPATIBILITY.md) |
| `compose.yaml`, `compose.dev-c.yaml`, `deploy/Dockerfile.backend` | [Deployment](DEPLOYMENT.md), [README_DEV_C](../README_DEV_C.md) |
| `src/NocIfc.Migrator/`, `Persistence/EntityFramework/Migrations/`, `contracts/column_defaults.json` | [Maintenance](MAINTENANCE.md), [Migration Compatibility](MIGRATION_COMPATIBILITY.md) |

QA tests and scripts are intentionally excluded from per-file documentation. Their behavior is covered by feature and operational guides; the active runtime's tests remain in the QA/test tree.
