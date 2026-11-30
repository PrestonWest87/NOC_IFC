# `NocIfc.Infrastructure/Persistence/Sqlite/SqliteReadinessProbe.cs`

**Source:** [`src/NocIfc.Infrastructure/Persistence/Sqlite/SqliteReadinessProbe.cs`](../../../../../src/NocIfc.Infrastructure/Persistence/Sqlite/SqliteReadinessProbe.cs)

## Readiness contract

`IsReadyAsync` opens a fresh SQLite connection, verifies a simple `SELECT 1`, then reads `alembic_version`. Readiness is true only when exactly one row exists and equals `20261125_0025`. Missing tables, multiple heads, wrong revision, connection errors, or query errors do not produce ready status; exceptions propagate to the host-specific caller, which decides whether to retry or report 503.

The probe does not run migrations or validate every table/column. The host-side migration/bootstrap tool is the schema authority. API and Worker startup/readiness fail closed until it has applied the supported head. `ExpectedSchemaRevision` must be changed alongside the migration baseline and host tools, not independently.
