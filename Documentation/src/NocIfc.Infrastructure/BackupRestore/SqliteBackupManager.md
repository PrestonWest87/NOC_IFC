# `NocIfc.Infrastructure/BackupRestore/SqliteBackupManager.cs`

**Source:** [`src/NocIfc.Infrastructure/BackupRestore/SqliteBackupManager.cs`](../../../../src/NocIfc.Infrastructure/BackupRestore/SqliteBackupManager.cs)

## Public operations and storage layout

Implements `IBackupManager` for full SQLite snapshot, encryption, upload staging, validation, download, retention, and restore. Backups live beside the configured database under `backups/`; staged packages live under `backups/staged/`. Paths are private on Unix (directory 0700, file 0600). A process-shared `.backup.lock` opened with exclusive sharing serializes backup creation, preparation, and restore installation; receiving a unique upload temp file does not hold the lock.

- `GetStatus` reports key readiness, effective byte bound, and the Sunday 00:00 `America/Chicago` scheduled policy.
- `CreateBackup` accepts only `manual`/`scheduled`, takes an online SQLite snapshot, writes a fast-Deflate ZIP containing the full database plus strict manifest, hashes the database during that archive pass, encrypts it, atomically renames the completed file into place, and prunes scheduled backups to the newest three. Manual and pre-restore safety files are not pruned automatically.
- `ListBackups` validates filename/regular-file shape and sorts by timestamp embedded in the name; `OpenBackupRead` streams a validated file path. `DeleteBackup` refuses scheduled packages.
- `StageUpload` streams the upload to a private temporary file, enforces the byte cap, moves the encrypted package into the staged directory, and returns preparation state `queued`. It does not decrypt or migrate on the API request.
- `HasPendingStagedBackups` reports whether a queued package still needs preparation (false while one prepared package is waiting to be used), and `StagedDirectory` is the folder the preparer watches.
- `PrepareNextStagedBackup` claims one queued package under the shared backup lock. The `restore-preparer` migrator container calls it when woken by a staged-folder change; it authenticates/decrypts, validates the manifest/checksum/archive/SQLite integrity, applies the current EF migration, invalidates restored sessions and account links, and persists the prepared database as `stage-<id>.prepared.sqlite`. It keeps only one prepared database at a time; later packages remain queued until the ready stage is restored or deleted. Atomic `stage-<id>.prepared.json` updates publish `queued`, `preparing`, `ready`, or `error`, the current message/percent, and final manifest metadata for the API/UI. A worker restart retries an interrupted `preparing` stage; an `error` stage waits for an explicit re-upload.
- `ValidateStagedBackup` independently revalidates the encrypted package. `DeleteStagedBackup` removes its preparation state and files under the shared backup lock.
- `RestoreStagedBackup` requires the caller's maintenance confirmation and a `ready` prepared database. It creates the pre-restore safety backup in the API process, then installs the already-migrated, credential-invalidated database by rename with rollback handling. Its optional progress callback reports copied/total SQLite pages, integrity checking, archive compression, encryption, and install phases.

## Diagnostics

`ILogger<SqliteBackupManager>` emits structured start/end records for backup creation, staging, package decryption, archive extraction, SQLite snapshot/integrity/hash checks, schema migration, credential invalidation, safety backup, and install/rollback. Snapshot progress reports copied/total SQLite pages; other large sequential I/O reports bytes and MiB/s every 256 MiB. SQLite online snapshot and `PRAGMA integrity_check` emit 15-second heartbeats. UI restore invokes the safety backup in the API process, so its logs are in the `api` container. Records carry `backup_id`, `stage_id`, or the optional upload operation ID, never encryption keys or database content. API upload records also include the HTTP trace ID and request `Content-Length` for comparing browser bytes with the multipart file bytes.

## Package format and cryptographic invariants

Encrypted-envelope version 1 starts with magic `NOCIFCBK`, a bounded JSON header, and AES-256-GCM records. Plaintext ZIP bytes are encrypted in 1 MiB chunks. Each record uses a 12-byte nonce made from an 8-byte random prefix plus a monotonically increasing 32-bit chunk index; the exact header frame, record type, and index are authenticated as AAD. An authenticated empty final record detects truncation/reordering. Keys are selected by key ID from `BACKUP_ENCRYPTION_KEYS` (JSON map of IDs to exactly 32-byte/64-hex-character keys); `BACKUP_ENCRYPTION_ACTIVE_KEY_ID` selects new writes while old IDs remain available for reads. Key ID format is 1–64 `[A-Za-z0-9_.-]` characters.

The archive manifest checks format/kind/category/timestamp, exact file inventory, table inventory/count, file sizes, and lowercase SHA-256 digests. New manifest version 2 packages use fast Deflate compression; version 1 uncompressed packages remain readable. Entry paths must be relative slash paths with no `..`, backslashes, directories, or duplicate names. The manifest is limited to 1 MiB and the header to 16 KiB. Both encrypted and decrypted payloads use `BACKUP_MAX_BYTES` (10 GiB default, 100 GiB hard maximum); the uncompressed database file is bounded while streaming and `PRAGMA integrity_check` must return `ok`.

Current backups include the database only. Legacy manifests may include `model/ml_model.pkl`; the entry is size/hash checked and then discarded, never restored as an active model. The archive is not a general-purpose ZIP importer.

## Snapshot and restore safety

`CreateSqliteSnapshot` uses `SqliteConnection.BackupDatabase` with a 60-second SQLite busy timeout so committed WAL content is included consistently. The snapshot is integrity-checked and its complete non-internal table-name inventory is recorded; SHA-256 is computed while the snapshot is compressed into the archive, avoiding a separate full-file hash pass. Scratch and package writes are buffered and flushed once with `fsync` when complete, not opened write-through. The decrypted archive is a transient scratch file and is deleted as soon as the database is extracted.

The `restore-preparer` runs [`DatabaseMigrator`](../Persistence/EntityFramework/DatabaseMigrator.md) on an extracted package copy and invalidates restored credentials before marking it ready. Python-era packages at Alembic `20261125_0025` are adopted, including the specifically recognized legacy schema variant; EF packages receive pending migrations. Older Alembic revisions and unrecognized schemas/data become a visible preparation error. Restore accepts only a prepared database and preserves audit history and other business rows.

If the live DB exists, a separate encrypted pre-restore manual safety snapshot is created before replacement. Writers are quiesced, so the live database and any WAL/SHM/journal sidecars are renamed aside to `.<db>.<id>.rollback-tmp*` siblings, and the prepared database is renamed into the live path. If installation fails, the new file and its sidecars are removed and the aside files are moved back; if there was no prior DB, the failed replacement is removed. The aside files are deleted after a successful install. Only the restored staged package and its prepared database are cleared; other queued packages remain.

## Failure and operational boundaries

Malformed keys, unsupported schema, wrong key/tag, bad manifest/inventory, oversized/truncated package, checksum mismatch, or SQLite corruption fail with `BackupException` before live replacement. Temporary workspaces delete decrypted/archive/database intermediates on disposal. `SqliteBackupManager` does not itself pause other processes; API/Worker/Webhook coordination is provided by [`SqliteRestoreMaintenanceControl`](SqliteRestoreMaintenanceControl.md) and the API restore coordinator.

See [backup and restore operations](../../../MAINTENANCE.md#database-backups) and [`IBackupManager`](../../NocIfc.Application/Abstractions/BackupRestore/IBackupManager.md).
