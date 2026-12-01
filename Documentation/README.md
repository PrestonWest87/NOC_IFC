# NOC IFC Documentation

This documentation describes the C# runtime on `dev`. The active application is the C# API, Worker, and SolarWinds Webhook with the existing React/Vite/Nginx frontend. The repository contains no Python: EF Core migrations, applied by the one-shot `migrate` service, own the SQLite schema and adopt databases created by the retired Python/Alembic stack. The parallel `dev-c` branch keeps separate Compose and data-directory settings.

## Start here

| Need | Document |
|---|---|
| Understand the active architecture and branch boundary | [README_DEV_C](../README_DEV_C.md), [Architecture](ARCHITECTURE.md) |
| Install and prepare the isolated dev database | [Getting Started](GETTING_STARTED.md), [Deployment](DEPLOYMENT.md) |
| Operate the workspace | [User Guide](USER_GUIDE.md), [Operations Reference](OPERATIONS_REFERENCE.md) |
| Review HTTP and WebSocket contracts | [API](API.md), [Permissions](PERMISSIONS.md) |
| Understand tables and SQLite upgrades | [Database Schema](DATABASE_SCHEMA.md), [Migration Compatibility](MIGRATION_COMPATIBILITY.md) |
| Follow data and action flows | [Data Flows](DATA_FLOWS.md), [Trigger and Action Flows](TRIGGER_ACTION_FLOWS.md) |
| Review scheduled work and escalation | [Scheduler](SCHEDULER.md), [Escalation](ESCALATION.md) |
| Operate the SolarWinds gateway | [Webhook](WEBHOOK.md) |
| Back up, restore, and troubleshoot | [Maintenance](MAINTENANCE.md), [Troubleshooting](TROUBLESHOOTING.md) |
| Find per-file source documentation | [`src/`](src/README.md), [`web/src/`](web/README.md) |

## Source-mirrored references

- `Documentation/src/` mirrors the active C# projects under `src/NocIfc.*`. Each tracked backend `.cs` file has a source-linked reference describing its role, public surface, validation, state changes, errors, persistence/provider behavior, and relevant boundaries.
- `Documentation/web/src/` mirrors `web/src/`. Each tracked frontend source file has a concise reference for its component/module contract, state and API interactions, permissions, and key behavior.
- Scaffolded EF entity classes and generated migration files are documented per folder rather than per file; schema workflow guarantees are in [Maintenance](MAINTENANCE.md) and [Migration Compatibility](MIGRATION_COMPATIBILITY.md).
- Dated engineering plans/logs from the earlier `main` Python-runtime work are isolated under [`history/main/`](history/main/) and are not current C# runtime specifications.
- The pre-existing untracked integration-plan and audit notes were moved into this root without changing their contents. They remain working notes, not current runtime specifications.

## Source of truth

Executable code and tracked configuration are authoritative. These guides describe current `dev` behavior; historical Python behavior is included only when needed to explain route compatibility or the shape of adopted databases and backups. Changes to public endpoints, permission keys, table shape, job schedules, and source-file responsibilities must update the matching guide and per-file reference in the same change.
