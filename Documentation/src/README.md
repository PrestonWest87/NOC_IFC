# C# Backend Source Reference

This tree mirrors the active backend source on `dev`. Every tracked C# file in `src/NocIfc.*` has an adjacent page linking to executable source and describing its purpose, types/methods, validation, state changes, errors, persistence/integration dependencies, and callers.

## Project boundaries

| Source project | Responsibility |
|---|---|
| `NocIfc.Domain` | Domain records and rules without transport or persistence dependencies. |
| `NocIfc.Application` | Feature use cases and ports; orchestration belongs here. |
| `NocIfc.Infrastructure` | SQLite persistence (raw-SQL stores and the EF Core model/migrations), external integrations, email, backup, and security implementations. |
| `NocIfc.Api` | HTTP/WebSocket adapters, authentication/authorization middleware, DTOs, and dependency composition. |
| `NocIfc.Worker` | Registry-driven scheduled work, job execution, and worker composition. |
| `NocIfc.Webhook` | Standalone SolarWinds request validation, bounded queue, and persistence host. |
| `NocIfc.Migrator` | One-shot schema migration, Alembic adoption, default seeding, offline restore, and the long-running `restore-preparer` mode. |

## Documentation rules

- The adjacent Markdown path mirrors the source path and uses the same basename with `.md`.
- Method descriptions explain behavior and invariants rather than repeating source statements verbatim.
- Database writes, transaction boundaries, external calls, permissions, time zones, fallback behavior, and error handling are called out where applicable.
- Related application abstractions, implementations, callers, and tests are linked when they clarify the contract.
- Update the page in the same change as the source. Do not copy stale signatures or generated line numbers.

## Database schema and generated files

There is no Python source on `dev`. EF Core owns the schema: [`NocIfc.Migrator`](NocIfc.Migrator/Program.md) applies migrations and seeds defaults, and adopts databases created by the retired Alembic tooling at `20261125_0025`. Scaffolded entity classes and EF-generated migration files carry no behavior and are documented per folder ([`Entities/`](NocIfc.Infrastructure/Persistence/EntityFramework/Entities/README.md), [`Migrations/`](NocIfc.Infrastructure/Persistence/EntityFramework/Migrations/README.md)) rather than per file. QA/test files are excluded from per-file pages.
