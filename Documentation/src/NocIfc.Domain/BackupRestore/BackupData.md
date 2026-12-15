# `BackupData`

**Source:** [`src/NocIfc.Domain/BackupRestore/BackupData.cs`](../../../../src/NocIfc.Domain/BackupRestore/BackupData.cs)

## Purpose

Defines the API/application contracts for full encrypted SQLite backup, staging, validation, and restore outcomes.

## Contract

`BackupEncryptionSettings` carries key configuration and size bound; status and entry records expose safe metadata. `ActiveBackup(Kind, StartedAt)` describes a backup being written now (`manual`, `scheduled`, or `pre-restore`). `StagedBackupEntry` also carries the asynchronous preparation state (`queued`, `preparing`, `ready`, `error`), message, percent, and error; the defaults (`ready`, 100%) describe a package with no preparation record. Staged and validation results describe authenticated package contents. `BackupRestoreResult` reports installation, invalidated credentials, safety backup, and staged-package cleanup. `BackupException` is the domain-level failure surfaced by backup operations.
