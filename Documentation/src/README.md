# C# Backend Source Reference

This tree mirrors the active backend source on `dev-c`. Every tracked C# file in `src/NocIfc.*` has an adjacent page linking to executable source and describing its purpose, types/methods, validation, state changes, errors, persistence/integration dependencies, and callers.

## Project boundaries

| Source project | Responsibility |
|---|---|
| `NocIfc.Domain` | Domain records and rules without transport or persistence dependencies. |
| `NocIfc.Application` | Feature use cases and ports; orchestration belongs here. |
| `NocIfc.Infrastructure` | SQLite persistence, external integrations, email, backup, and security implementations. |
| `NocIfc.Api` | HTTP/WebSocket adapters, authentication/authorization middleware, DTOs, and dependency composition. |
| `NocIfc.Worker` | Registry-driven scheduled work, job execution, and worker composition. |
| `NocIfc.Webhook` | Standalone SolarWinds request validation, bounded queue, and persistence host. |

## Documentation rules

- The adjacent Markdown path mirrors the source path and uses the same basename with `.md`.
- Method descriptions explain behavior and invariants rather than repeating source statements verbatim.
- Database writes, transaction boundaries, external calls, permissions, time zones, fallback behavior, and error handling are called out where applicable.
- Related application abstractions, implementations, callers, and tests are linked when they clarify the contract.
- Update the page in the same change as the source. Do not copy stale signatures or generated line numbers.

## Retained host-side Python modules

The only retained Python source modules outside migrations are `src/core/` and `src/models/`; they support explicit host-side Alembic/bootstrap and encrypted-backup maintenance, not API/Worker/Webhook runtime execution. Their source-linked references are under [`host-python/core/`](host-python/core/) and [`host-python/models/`](host-python/models/). CLI scripts, QA/tests, and individual migration revision scripts are excluded from per-file pages; their supported workflows and revision behavior are covered by [Maintenance](../MAINTENANCE.md) and [Migration Compatibility](../MIGRATION_COMPATIBILITY.md).
