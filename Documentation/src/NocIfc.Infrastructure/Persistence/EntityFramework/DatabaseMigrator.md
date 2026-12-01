# `NocIfc.Infrastructure/Persistence/EntityFramework/DatabaseMigrator.cs`

**Source:** [`src/NocIfc.Infrastructure/Persistence/EntityFramework/DatabaseMigrator.cs`](../../../../../src/NocIfc.Infrastructure/Persistence/EntityFramework/DatabaseMigrator.cs)

## Purpose

`Migrate(databasePath, logger)` brings one SQLite file to the latest EF Core migration and returns the migrations it applied. It is the only schema-changing path. [`NocIfc.Migrator`](../../../NocIfc.Migrator/Program.md) calls it before the hosts start, and [`SqliteBackupManager`](../../BackupRestore/SqliteBackupManager.md) calls it on the temporary database extracted from a backup before staging or restoring it.

## Supported starting points

| Database state | Behavior |
|---|---|
| Missing file or no tables | The baseline migration creates the schema; later migrations follow. |
| `alembic_version = 20261125_0025` without `__EFMigrationsHistory` (Python-era production database or backup) | **Adoption.** The schema is compared with the embedded Alembic snapshot through [`SchemaSnapshot`](SchemaSnapshot.md). If it matches, `__EFMigrationsHistory` is created and the baseline row is inserted in one transaction, without running the baseline. Later migrations then apply normally. |
| `__EFMigrationsHistory` present | Pending migrations are applied. |
| Any other Alembic revision, tables without either history, or a schema that differs from the snapshot | `InvalidOperationException` and no changes. The schema mismatch message lists the differing normalized lines. |

Adoption leaves every table, row, and the `alembic_version` table untouched. Until a later migration changes the schema, the Python `main` release can still start on an adopted file; it ignores the EF history table.

## Concurrency and errors

EF Core takes its SQLite migration lock (`__EFMigrationsLock`) during `Migrate()`. Run the migrator once, with the hosts stopped; the hosts only check readiness. `LatestMigrationId` is computed from the compiled migrations and used by [`SqliteReadinessProbe`](../Sqlite/SqliteReadinessProbe.md).

Tests: `qa/NocIfc.Application.Tests/EntityFrameworkMigrationTests.cs` cover fresh creation, adoption, idempotence, and every refusal.
