# NOC IFC Documentation

This documentation describes the C# runtime on `dev`. The active application is the C# API, Worker, and SolarWinds Webhook with the existing React/Vite/Nginx frontend. The repository contains no Python: EF Core migrations, applied by the one-shot `migrate` service, own the SQLite schema and adopt databases created by the retired Python/Alembic stack.

## Start here

| Need | Document |
|---|---|
| Understand the static GitHub Pages showcase and its deployment | [GitHub Pages Showcase](GITHUB_PAGES_SHOWCASE.md) |
| Understand the active architecture and the C# conversion history | [Architecture](ARCHITECTURE.md), [conversion record](../README_DEV_C.md) |
| Install and prepare the isolated dev database | [Getting Started](GETTING_STARTED.md), [Deployment](DEPLOYMENT.md) |
| Operate the workspace | [User Guide](USER_GUIDE.md), [Operations Reference](OPERATIONS_REFERENCE.md) |
| Review HTTP and WebSocket contracts | [API](API.md), [Permissions](PERMISSIONS.md) |
| Understand tables and SQLite upgrades | [Database Schema](DATABASE_SCHEMA.md), [Migration Compatibility](MIGRATION_COMPATIBILITY.md) |
| Follow data and action flows | [Data Flows](DATA_FLOWS.md), [Trigger and Action Flows](TRIGGER_ACTION_FLOWS.md) |
| Review scheduled work and escalation | [Scheduler](SCHEDULER.md), [Escalation](ESCALATION.md) |
| Understand model budgeting, preprocessing, untrusted evidence, and cache behavior | [LLM Pipeline](LLM_PIPELINE.md) |
| Operate the SolarWinds gateway | [Webhook](WEBHOOK.md) |
| Back up, restore, and troubleshoot | [Maintenance](MAINTENANCE.md), [Troubleshooting](TROUBLESHOOTING.md) |
| Find per-file source documentation | [Code Reference](CODE_REFERENCE.md), [`src/`](src/README.md), [`web/src/`](web/README.md) |

## Source-mirrored references

- `Documentation/src/` mirrors the C# projects under `src/NocIfc.*`. Each hand-written `.cs` file has a source-linked page describing its role, public surface, validation, state changes, errors, persistence/provider behavior, and boundaries. Scaffolded EF entity classes and generated migrations are documented per folder.
- `Documentation/web/src/` mirrors `web/src/`. Route pages also document their `pages/<feature>/` folder; `pages/admin/`, `components/ui/`, and `components/widgets/` have folder pages.
- [Code Reference](CODE_REFERENCE.md) holds the exact coverage rules, writing standard, and review checklist; [Documentation Audit](DOCUMENTATION_AUDIT.md) records the latest verification.
- Python-era plans and logs from `main` were removed; read them from Git history if needed.

## Source of truth

Executable code and tracked configuration are authoritative. These guides describe current `dev` behavior; historical Python behavior is included only when needed to explain route compatibility or the shape of adopted databases and backups. Changes to public endpoints, permission keys, table shape, job schedules, and source-file responsibilities must update the matching guide and per-file reference in the same change.
