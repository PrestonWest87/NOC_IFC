# `IBackupManager`

**Source:** [`src/NocIfc.Application/Abstractions/BackupRestore/IBackupManager.cs`](../../../../../src/NocIfc.Application/Abstractions/BackupRestore/IBackupManager.cs)

## Purpose

Application-facing port for encrypted full SQLite snapshots, staged package validation, restore, and staged-file management.

## Contract

Synchronous operations create/list/open/delete backups, stage uploads, validate packages, restore only after maintenance confirmation, and clear staged packages. `StageUpload` accepts an optional diagnostic operation ID for correlating request logs; it is not stored in the package. Package format, integrity checks, encryption, key rotation, file permissions, rollback, and retention are implemented by `SqliteBackupManager`.
