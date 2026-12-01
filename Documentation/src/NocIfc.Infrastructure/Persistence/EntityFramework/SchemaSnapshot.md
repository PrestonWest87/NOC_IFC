# `NocIfc.Infrastructure/Persistence/EntityFramework/SchemaSnapshot.cs`

**Source:** [`src/NocIfc.Infrastructure/Persistence/EntityFramework/SchemaSnapshot.cs`](../../../../../src/NocIfc.Infrastructure/Persistence/EntityFramework/SchemaSnapshot.cs)

## Purpose

`Read` produces a sorted, normalized description of an SQLite schema from `sqlite_master` and the `pragma_table_info`, `pragma_index_list`, `pragma_index_info`, and `pragma_foreign_key_list` functions. It covers tables, column type/nullability/default/key position, index columns/uniqueness/origin (`pk`, `u` inline unique, `c` created index), foreign keys with update/delete actions, and `AUTOINCREMENT`.

Names that do not change behavior are excluded: constraint and auto-index names, column order, DDL whitespace, and the bookkeeping tables `alembic_version`, `__EFMigrationsHistory`, and `__EFMigrationsLock`. The retired Python-only `jms_crime_incidents` table is also excluded and preserved. Defaults are compared without wrapping parentheses, so `DEFAULT 0` and `DEFAULT (0)` are equal.

`AlembicBaseline()` returns the embedded [`Migrations/alembic_20261125_0025.schema`](../../../../../src/NocIfc.Infrastructure/Persistence/EntityFramework/Migrations/alembic_20261125_0025.schema), captured from a database Alembic created at `20261125_0025`. `Diff` formats missing (`-`) and unexpected (`+`) lines for errors and test output.

## Contract

A fresh database created by the EF baseline and a canonical Alembic `20261125_0025` database must produce identical snapshots. `IsCompatibleLegacyAlembicShape` additionally recognizes only the known initial-Alembic migration defaults/type/nullability differences, a missing crime-dispatch column/index, and the legacy unique node-alias index. [`DatabaseMigrator`](DatabaseMigrator.md) validates relevant data and repairs the missing column/index and uniqueness difference transactionally; all other differences are refused. The snapshot file is fixed; never regenerate it from an EF-created database.
