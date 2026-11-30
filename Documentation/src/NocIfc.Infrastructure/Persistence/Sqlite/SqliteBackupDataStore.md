# `NocIfc.Infrastructure/Persistence/Sqlite/SqliteBackupDataStore.cs`

**Source:** [`src/NocIfc.Infrastructure/Persistence/Sqlite/SqliteBackupDataStore.cs`](../../../../../src/NocIfc.Infrastructure/Persistence/Sqlite/SqliteBackupDataStore.cs)

## Scope: legacy partial tools only

Implements `IBackupDataStore` for compatibility exports/imports exposed as legacy JSON/settings/database-row operations. It is not the full backup implementation: complete authenticated encrypted snapshots are handled by [`SqliteBackupManager`](../../BackupRestore/SqliteBackupManager.md), which captures every SQLite table through the SQLite online backup API.

The explicit `ModelTables` allowlist contains 28 supported legacy tables. It intentionally excludes newer/unsupported app state such as Operational Email, Settings reference directories, and other tables absent from the old JSON contract. `ExportAllTablesAsync` exports only those allowlisted tables. `GetLegacySettingsBackupAsync` projects keywords, feeds, locations, and aliases into the legacy field names; the matching import is append/merge-only by each table's natural unique key.

## Import behavior

`RestoreLegacySettingsBackupAsync` validates each top-level collection and row shape, maps legacy aliases (`type/prio`, `pattern/mapped/conf/ver`) to current column names, skips existing natural keys, and commits all supported rows atomically. It does not replace the rest of the database.

`ImportAllTablesAsync` runs a table-by-table JSON import over the allowlist. It can merge or clear-and-replace the legacy table subset; clearing locations also clears site contacts first. Merge mode skips existing primary IDs. Missing/empty table arrays do not delete data. Input rows must be objects and values are converted against discovered target SQLite column types.

`ImportDatabaseRowsAsync` opens an uploaded SQLite file read-only, introspects only allowlisted source tables and current target columns, and appends rows in one target transaction. It disables target foreign-key enforcement only during import and re-enables it in `finally`. Rows containing site contacts are normalized/validated and skipped if they contain no fields; contacts must reference an existing target monitored location. Import rollback occurs on conversion/insert failure. It does not run Alembic migrations or install the uploaded file as the live database.

## Serialization and safety

JSON columns are parsed when possible and left as strings when invalid. Boolean/date/blob conversion follows SQLite column type metadata; BLOBs use base64. Table/column identifiers come from the fixed allowlist and SQLite schema introspection and are quoted; values are parameterized. Inserted row counts are returned per table. This adapter does not provide encryption, full-schema coverage, restore rollback, secrets policy, or a consistent full-database snapshot; use the full backup APIs/manager for disaster recovery.
