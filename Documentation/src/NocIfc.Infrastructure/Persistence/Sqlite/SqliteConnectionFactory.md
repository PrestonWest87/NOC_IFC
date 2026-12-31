# `NocIfc.Infrastructure/Persistence/Sqlite/SqliteConnectionFactory.cs`

**Source:** [`src/NocIfc.Infrastructure/Persistence/Sqlite/SqliteConnectionFactory.cs`](../../../../../src/NocIfc.Infrastructure/Persistence/Sqlite/SqliteConnectionFactory.cs)

## Construction and invariants

The singleton factory accepts only an absolute `sqlite:///` URL and a rooted filesystem path. It URI-decodes the path, canonicalizes it with `Path.GetFullPath`, and configures Microsoft.Data.Sqlite for read/write mode with pooling disabled. Invalid/non-SQLite/relative configuration fails at startup; it does not silently create an in-memory or alternative database.

`Create()` returns a new unopened connection each time. Callers own asynchronous open/dispose and transaction boundaries. `DatabasePath` is shared with readiness, restore coordination, backup snapshots, and restore-control sidecar paths.

## Related code

- [`SqliteReadinessProbe`](SqliteReadinessProbe.md) checks database and migration head.
- [Database/schema guide](../../../../reference/DATABASE_SCHEMA.md) describes the EF-migration-owned schema contract.
