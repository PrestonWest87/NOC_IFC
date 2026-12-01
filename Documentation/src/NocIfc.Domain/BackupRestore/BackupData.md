# `BackupData`

**Source:** [`src/NocIfc.Domain/BackupRestore/BackupData.cs`](../../../../src/NocIfc.Domain/BackupRestore/BackupData.cs)

## Purpose

Defines the API/application contracts for full encrypted SQLite backup, staging, validation, and restore outcomes.

## Contract

`BackupEncryptionSettings` carries key configuration and size bound; status and entry records expose safe metadata. Staged and validation results describe authenticated package contents. `BackupRestoreResult` reports installation, invalidated credentials, safety backup, and staged-package cleanup. `BackupException` is the domain-level failure surfaced by backup operations.
