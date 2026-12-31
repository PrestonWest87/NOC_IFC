# `NocIfc.Infrastructure/Persistence/EntityFramework/DatabaseMigrator.cs`

**Source:** [`src/NocIfc.Infrastructure/Persistence/EntityFramework/DatabaseMigrator.cs`](../../../../../src/NocIfc.Infrastructure/Persistence/EntityFramework/DatabaseMigrator.cs)

## Purpose

`Migrate(databasePath, logger)` brings one SQLite file to the latest EF Core migration and returns the migrations it applied. It is the only schema-changing path. [`NocIfc.Migrator`](../../../NocIfc.Migrator/Program.md) calls it before the hosts start, and [`SqliteBackupManager`](../../BackupRestore/SqliteBackupManager.md) calls it on the temporary database extracted from a backup before staging or restoring it.

## Supported starting points

| Database state | Behavior |
|---|---|
| Missing file or no tables | The baseline migration creates the schema; later migrations follow. |
| `alembic_version = 20261125_0025` without `__EFMigrationsHistory` (Python-era production database or backup) | **Adoption.** The schema is checked against the embedded snapshot through [`SchemaSnapshot`](SchemaSnapshot.md). Exact matches are recorded directly. A specifically recognized legacy shape is data-validated, repaired, and recorded in one transaction. Later migrations then apply normally. |
| `__EFMigrationsHistory` present | Pending migrations are applied. |
| Any other Alembic revision, tables without either history, or an unrecognized schema/data shape | `InvalidOperationException` and no changes. The schema mismatch message lists the differing normalized lines. |

Recognized legacy adoption adds `crime_incidents.is_alert_dispatched` with existing rows marked undispatched when absent, aligns the node-alias index with the EF baseline, and adds `__EFMigrationsHistory`. All three changes share one transaction. It retains the `alembic_version` table, every existing row, and the unused historical `jms_crime_incidents` table. Nullable `users.created_at` is accepted only when no row is null; integer-affinity priorities are accepted only when all stored values are text.

## Role-based access preflight

When `ConvertToRoleBasedAccess` is pending, `PreflightRoleBasedAccessConversion` runs before `Migrate()` applies anything. It skips databases without a `roles` table (new installs). Otherwise it stops with `InvalidOperationException`, changing nothing, if a stored grant string is in neither `RbacLegacyPermissionMap.Rows` nor `RetiredLegacyKeys` (the message names them), or if users exist but none is an active user with an administrator role name. Retired strings are counted in the log. The restore paths call `Migrate`, so the same checks protect pre-upgrade backups. See [Migration Compatibility](../../../../reference/MIGRATION_COMPATIBILITY.md#role-based-access-conversion).

## Concurrency and errors

EF Core takes its SQLite migration lock (`__EFMigrationsLock`) during `Migrate()`. Run the migrator once, with the hosts stopped; the hosts only check readiness. `LatestMigrationId` is computed from the compiled migrations and used by [`SqliteReadinessProbe`](../Sqlite/SqliteReadinessProbe.md).

Tests: `qa/NocIfc.Application.Tests/EntityFrameworkMigrationTests.cs` cover fresh creation, exact and legacy-shape adoption, data preservation, idempotence, and refusal of unknown differences.
