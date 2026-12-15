# `IBackupManager`

**Source:** [`src/NocIfc.Application/Abstractions/BackupRestore/IBackupManager.cs`](../../../../../src/NocIfc.Application/Abstractions/BackupRestore/IBackupManager.cs)

## Purpose

Application-facing port for encrypted full SQLite snapshots, asynchronous staged-package preparation, restore coordination, and staged-file management.

## Contract

Operations report status and the backup currently being written by any process (`GetActiveBackup`), create/list/open/delete backups, queue uploaded packages, wait for shared file operations to finish, list/delete/validate staged packages, and install only a ready database after maintenance confirmation. `StageUpload` accepts an optional diagnostic operation ID for correlating request logs; it is not stored in the package. Package format, preparation, integrity checks, encryption, key rotation, file permissions, rollback, and retention are implemented by `SqliteBackupManager` and the migrator worker.
