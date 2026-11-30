# NOC IFC Documentation

This documentation is for the `dev-c` branch. Its active application runtime is the C# API, Worker, and SolarWinds Webhook with the existing React/Vite/Nginx frontend. The Python application runtime and its container dependencies have been removed; retained Python supports host-side migration/bootstrap, encrypted-backup maintenance, and saved-route comparison.

## Start here

| Need | Document |
|---|---|
| Understand the active architecture and branch boundary | [README_DEV_C](../README_DEV_C.md), [Architecture](ARCHITECTURE.md) |
| Install and prepare a fresh dev-c database | [Getting Started](GETTING_STARTED.md), [Deployment](DEPLOYMENT.md) |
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
- `Documentation/src/host-python/` covers retained host-side `src/core/` and `src/models/` modules used by explicit migration/bootstrap and offline backup maintenance. Per-file documentation excludes QA/tests, CLI scripts, and individual migration revision scripts; workflow guarantees remain in [Maintenance](MAINTENANCE.md) and [Migration Compatibility](MIGRATION_COMPATIBILITY.md).
- Dated engineering plans/logs from the earlier `main` Python-runtime work are isolated under [`history/main/`](history/main/) and are not current dev-c specifications.
- The pre-existing untracked integration-plan and audit notes were moved into this root without changing their contents. They remain working notes, not current runtime specifications.

## Source of truth

Executable code and tracked configuration are authoritative. These guides describe current `dev-c` behavior; historical Python behavior is included only when needed to explain route compatibility or SQLite migration/backup recovery. Changes to public endpoints, permission keys, table shape, job schedules, and source-file responsibilities must update the matching guide and per-file reference in the same change.
