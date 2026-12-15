# `IBackupDataStore`

**Source:** [`src/NocIfc.Application/Abstractions/BackupRestore/IBackupDataStore.cs`](../../../../../src/NocIfc.Application/Abstractions/BackupRestore/IBackupDataStore.cs)

## Purpose

Separates legacy model-row JSON migration tools from encrypted full-database backup/restore.

## Contract

The interface supports the four-collection legacy settings format, model-table export/import/merge, and import of rows from an uploaded SQLite database file. These methods do not replace the database file; disaster recovery uses `IBackupManager` and encrypted snapshots.
