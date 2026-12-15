# `NocIfc.Infrastructure/Persistence/Sqlite/SqliteReadinessProbe.cs`

**Source:** [`src/NocIfc.Infrastructure/Persistence/Sqlite/SqliteReadinessProbe.cs`](../../../../../src/NocIfc.Infrastructure/Persistence/Sqlite/SqliteReadinessProbe.cs)

## Readiness contract

`IsReadyAsync` opens a fresh SQLite connection and reads the newest `__EFMigrationsHistory` entry. Readiness is true only when it equals `ExpectedMigration`, the latest migration compiled into this build ([`DatabaseMigrator.LatestMigrationId`](../EntityFramework/DatabaseMigrator.md)). A missing history table (a database that was never migrated or adopted), an older migration, a newer migration from a later build, connection errors, and query errors are not ready. Exceptions propagate to the host-specific caller, which retries or reports 503.

The probe never migrates. [`NocIfc.Migrator`](../../../NocIfc.Migrator/Program.md) is the schema authority and runs before the hosts start.
