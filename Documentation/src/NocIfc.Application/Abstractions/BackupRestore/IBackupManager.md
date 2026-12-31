# `IBackupManager`

**Source:** [`src/NocIfc.Application/Abstractions/BackupRestore/IBackupManager.cs`](../../../../../src/NocIfc.Application/Abstractions/BackupRestore/IBackupManager.cs)

## Purpose

Application-facing port for encrypted full SQLite snapshots, asynchronous staged-package preparation, restore coordination, and staged-file management.

## Contract

The port supports these operations:

- Report status and identify the backup currently being written by any process with `GetActiveBackup`.
- Create, list, open, and delete backups.
- Queue uploaded packages and wait for shared file operations to finish.
- List, delete, and validate staged packages.
- Install a ready database after maintenance is confirmed.

`StageUpload` accepts an optional diagnostic operation ID for correlating request logs. It is not stored in the package. `SqliteBackupManager` and the migrator worker implement package format, preparation, integrity checks, encryption, key rotation, file permissions, rollback, and retention.
