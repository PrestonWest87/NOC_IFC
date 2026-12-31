# `NocIfc.Infrastructure/BackupRestore/SqliteBackupManager.cs`

**Source:** [`src/NocIfc.Infrastructure/BackupRestore/SqliteBackupManager.cs`](../../../../src/NocIfc.Infrastructure/BackupRestore/SqliteBackupManager.cs)

## Public operations and storage layout

Implements `IBackupManager` for full SQLite snapshot, encryption, upload staging, validation, download, retention, and restore. Backups live beside the configured database under `backups/`; staged packages live under `backups/staged/`. Paths are private on Unix (directory 0700, file 0600). A process-shared `.backup.lock` opened with exclusive sharing serializes backup creation, preparation, and restore installation; receiving a unique upload temp file does not hold the lock.

- `GetStatus` reports key readiness, effective byte bound, and the Sunday 00:00 `America/Chicago` scheduled policy.
- `CreateBackup` accepts only `manual` or `scheduled`. It takes an online SQLite snapshot and writes a fast-Deflate ZIP with the full database and strict manifest. It hashes the database during that archive pass, encrypts the archive, and atomically renames the completed file into place.

  Scheduled backups are pruned to the newest three. Manual and pre-restore safety backups are not pruned automatically.
- `GetActiveBackup` reports a backup that any process sharing the backup directory is writing right now (`kind` `manual`/`scheduled`/`pre-restore` and start time), for the status bar. `CreateBackup` writes `.backup-active.json` after taking `.backup.lock` and deletes it before releasing the lock. A marker whose lock is free was therefore left by a crashed process: the read deletes it and returns `null` instead of reporting a phantom backup. A marker caught mid-write reads as an unnamed `backup`.
- `ListBackups` validates filename/regular-file shape and sorts by timestamp embedded in the name; `OpenBackupRead` streams a validated file path. `DeleteBackup` refuses scheduled packages.
- `StageUpload` streams the upload to a private temporary file, enforces the byte cap, moves the encrypted package into the staged directory, and returns preparation state `queued`. It does not decrypt or migrate on the API request.
- `HasPendingStagedBackups` reports whether a queued package still needs preparation (false while one prepared package is waiting to be used), and `StagedDirectory` is the folder the preparer watches.
- `PrepareNextStagedBackup` claims one queued package under the shared backup lock. The `restore-preparer` migrator container calls it after a staged-folder change.

  The preparer authenticates and decrypts the package, validates its manifest/checksum/archive/SQLite integrity, applies the current EF migration, invalidates restored sessions and account links, and saves the prepared database as `stage-<id>.prepared.sqlite`.

  Only one prepared database is kept at a time. Later packages remain queued until the ready stage is restored or deleted. Atomic `stage-<id>.prepared.json` updates publish `queued`, `preparing`, `ready`, or `error`, the current message and percent, and final manifest metadata for the API/UI.

  A worker restart retries a `preparing` stage that was interrupted. An `error` stage waits for an explicit re-upload.
- `ValidateStagedBackup` independently revalidates the encrypted package. `DeleteStagedBackup` removes its preparation state and files under the shared backup lock.
- `RestoreStagedBackup` requires the caller's maintenance confirmation and a `ready` prepared database. It creates the pre-restore safety backup in the API process, then installs the already-migrated, credential-invalidated database by rename with rollback handling. Its optional progress callback reports copied/total SQLite pages, integrity checking, archive compression, encryption, and install phases.

## Diagnostics

`ILogger<SqliteBackupManager>` writes structured start/end records for backup creation, staging, package decryption, archive extraction, SQLite snapshot/integrity/hash checks, schema migration, credential invalidation, safety backup, and install/rollback.

Snapshot progress reports copied and total SQLite pages. Other large sequential I/O reports bytes and MiB/s every 256 MiB. SQLite online snapshots and `PRAGMA integrity_check` emit heartbeats every 15 seconds.

The API process creates the safety backup during a UI restore, so its logs are in the `api` container. Log records include `backup_id`, `stage_id`, or the optional upload operation ID. They never include encryption keys or database content. API upload records also include the HTTP trace ID and request `Content-Length`, so operators can compare browser bytes with multipart file bytes.

## Package format and cryptographic invariants

Encrypted-envelope version 1 begins with magic `NOCIFCBK`, a bounded JSON header, and AES-256-GCM records. It encrypts the plaintext ZIP in 1 MiB chunks.

Each record uses a 12-byte nonce: an 8-byte random prefix plus a monotonically increasing 32-bit chunk index. The exact header frame, record type, and index are authenticated as AAD. An authenticated empty final record detects truncation or reordering.

`BACKUP_ENCRYPTION_KEYS` is a JSON map from key IDs to keys that are exactly 32 bytes (64 hex characters). `BACKUP_ENCRYPTION_ACTIVE_KEY_ID` selects the key for new backups. Older key IDs remain available for reading. A key ID is 1–64 characters matching `[A-Za-z0-9_.-]`.

The archive manifest checks format, kind, category, timestamp, exact file inventory, table inventory/count, file sizes, and lowercase SHA-256 digests. Manifest version 2 uses fast Deflate compression. Version 1 uncompressed packages remain readable.

Entry paths must be relative slash paths. They cannot contain `..`, backslashes, directories, or duplicate names. The manifest is limited to 1 MiB; the header is limited to 16 KiB.

`BACKUP_MAX_BYTES` limits both encrypted and decrypted payloads. Its default is 10 GiB; the hard maximum is 100 GiB. The manager bounds the uncompressed database while streaming. `PRAGMA integrity_check` must return `ok`.

Current backups include the database only. Legacy manifests may include `model/ml_model.pkl`; the entry is size/hash checked and then discarded, never restored as an active model. The archive is not a general-purpose ZIP importer.

## Snapshot and restore safety

`CreateSqliteSnapshot` uses `SqliteConnection.BackupDatabase` with a 60-second SQLite busy timeout. This includes committed WAL content consistently.

The manager checks snapshot integrity and records all non-internal table names. It computes SHA-256 while compressing the snapshot into the archive, avoiding a separate full-file hash pass.

Scratch and package writes are buffered, then flushed once with `fsync` when complete. They are not opened write-through. The manager deletes the decrypted archive scratch file as soon as it extracts the database.

The `restore-preparer` runs [`DatabaseMigrator`](../Persistence/EntityFramework/DatabaseMigrator.md) on an extracted package copy and invalidates restored credentials before marking it ready. Python-era packages at Alembic `20261125_0025` are adopted, including the specifically recognized legacy schema variant; EF packages receive pending migrations. Older Alembic revisions and unrecognized schemas/data become a visible preparation error. Restore accepts only a prepared database and preserves audit history and other business rows.

If the live database exists, the API creates a separate encrypted pre-restore manual safety snapshot before replacement.

After writers are quiesced, the manager renames the live database and any WAL/SHM/journal sidecars to `.<db>.<id>.rollback-tmp*` sibling files. It then renames the prepared database into the live path.

If installation fails, the manager removes the new file and its sidecars, then moves the aside files back. If there was no previous database, it removes the failed replacement. After a successful install, it deletes the aside files.

The restore clears only the restored staged package and its prepared database. Other queued packages remain.

## Failure and operational boundaries

Without an encryption key, backup operations fail with: "Backups are unavailable: the server has no backup encryption key (BACKUP_ENCRYPTION_KEYS)."

The manager throws `BackupException` before replacing the live database if it finds malformed keys, an unsupported schema, a wrong key/tag, a bad manifest/inventory, an oversized or truncated package, a checksum mismatch, or SQLite corruption.

Temporary workspaces delete decrypted, archive, and database intermediates when disposed. `SqliteBackupManager` does not pause other processes. [`SqliteRestoreMaintenanceControl`](SqliteRestoreMaintenanceControl.md) and the API restore coordinator handle API/Worker/Webhook coordination.

See [backup and restore operations](../../../operations/MAINTENANCE.md#database-backups) and [`IBackupManager`](../../NocIfc.Application/Abstractions/BackupRestore/IBackupManager.md).
