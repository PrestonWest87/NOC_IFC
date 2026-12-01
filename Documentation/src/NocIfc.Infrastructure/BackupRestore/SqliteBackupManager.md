# `NocIfc.Infrastructure/BackupRestore/SqliteBackupManager.cs`

**Source:** [`src/NocIfc.Infrastructure/BackupRestore/SqliteBackupManager.cs`](../../../../src/NocIfc.Infrastructure/BackupRestore/SqliteBackupManager.cs)

## Public operations and storage layout

Implements `IBackupManager` for full SQLite snapshot, encryption, upload staging, validation, download, retention, and restore. Backups live beside the configured database under `backups/`; staged packages live under `backups/staged/`. Paths are private on Unix (directory 0700, file 0600). A process-shared `.backup.lock` opened with exclusive sharing serializes create/stage/restore operations.

- `GetStatus` reports key readiness, effective byte bound, and the Sunday 00:00 `America/Chicago` scheduled policy.
- `CreateBackup` accepts only `manual`/`scheduled`, takes an online SQLite snapshot, writes a no-compression ZIP containing the full database plus strict manifest, encrypts it, atomically renames the completed file into place, and prunes scheduled backups to the newest three. Manual and pre-restore safety files are not pruned automatically.
- `ListBackups` validates filename/regular-file shape and sorts by timestamp embedded in the name; `OpenBackupRead` streams a validated file path. `DeleteBackup` refuses scheduled packages.
- `StageUpload` streams the upload to a private temporary file and enforces the byte cap. It then authenticates, decrypts, and validates the package once (checksum during extraction, then SQLite integrity, table inventory, and schema migration) and moves the package into the staged directory. The migrated database is kept beside it as `stage-<id>.prepared.sqlite`, with `stage-<id>.prepared.json` holding the manifest timestamp, table count, and model flag. Validation scratch is created in a hidden directory under `backups/staged`, so the prepared database is placed by rename. `ValidateStagedBackup` revalidates the package. `DeleteStagedBackup` and `ClearStagedBackups` also remove the prepared files.
- `RestoreStagedBackup` requires the caller's maintenance confirmation. It uses the prepared database; if that is missing (staged before this change, or consumed by a failed install), it prepares it from the package first. It runs `DatabaseMigrator` again (a no-op unless the build gained migrations since staging), invalidates restored capabilities, creates a pre-restore safety backup, and installs by rename with rollback handling. Its optional progress callback reports validation (fallback only), schema, safety-backup, and install phases.

## Diagnostics

`ILogger<SqliteBackupManager>` emits structured start/end records for backup creation, staging, package decryption, archive extraction, SQLite snapshot/integrity/hash checks, schema migration, credential invalidation, safety backup, and install/rollback. Large sequential I/O reports bytes and MiB/s every 256 MiB; SQLite online snapshot and `PRAGMA integrity_check` emit 15-second heartbeats. Records carry `backup_id`, `stage_id`, or the optional upload operation ID, never encryption keys or database content. API upload records also include the HTTP trace ID and request `Content-Length` for comparing browser bytes with the multipart file bytes.

## Package format and cryptographic invariants

Format version 1 starts with magic `NOCIFCBK`, a bounded JSON header, and AES-256-GCM records. Plaintext ZIP bytes are encrypted in 1 MiB chunks. Each record uses a 12-byte nonce made from an 8-byte random prefix plus a monotonically increasing 32-bit chunk index; the exact header frame, record type, and index are authenticated as AAD. An authenticated empty final record detects truncation/reordering. Keys are selected by key ID from `BACKUP_ENCRYPTION_KEYS` (JSON map of IDs to exactly 32-byte/64-hex-character keys); `BACKUP_ENCRYPTION_ACTIVE_KEY_ID` selects new writes while old IDs remain available for reads. Key ID format is 1–64 `[A-Za-z0-9_.-]` characters.

The archive manifest checks format/kind/category/timestamp, exact file inventory, table inventory/count, file sizes, and lowercase SHA-256 digests. Entry paths must be relative slash paths with no `..`, backslashes, directories, duplicate names, or compressed entries. The manifest is limited to 1 MiB and the header to 16 KiB. Both encrypted and decrypted payloads use `BACKUP_MAX_BYTES` (10 GiB default, 100 GiB hard maximum); the database file is bounded again while streaming and `PRAGMA integrity_check` must return `ok`.

Current backups include the database only. Legacy manifests may include `model/ml_model.pkl`; the entry is size/hash checked and then discarded, never restored as an active model. The archive is not a general-purpose ZIP importer.

## Snapshot and restore safety

`CreateSqliteSnapshot` uses `SqliteConnection.BackupDatabase` with a 60-second SQLite busy timeout so committed WAL content is included consistently. The snapshot is integrity-checked and its complete non-internal table-name inventory and SHA-256 are recorded. Scratch and package writes are buffered and flushed once with `fsync` when complete, not opened write-through. The decrypted archive is a transient scratch file and is deleted as soon as the database is extracted.

Staging and restore migrate the extracted temporary database with [`DatabaseMigrator`](../Persistence/EntityFramework/DatabaseMigrator.md): Python-era packages at Alembic `20261125_0025` are adopted, including the specifically recognized legacy schema variant. EF packages receive pending migrations. Packages at older Alembic revisions, or with unrecognized schemas/data, are rejected at upload with the migrator's reason; the uploaded archive and live database are not modified by compatibility validation. `InvalidateRestoredCredentials` runs inside the restored database before installation: it clears legacy session tokens, deletes `user_sessions`, revokes unused registration invites, consumes unused password-reset tokens, and invalidates pending recovery-email verification tokens. Audit history and other business rows remain intact.

If the live DB exists, a separate encrypted pre-restore manual safety snapshot is created before replacement. Writers are quiesced, so the live database and any WAL/SHM/journal sidecars are renamed aside to `.<db>.<id>.rollback-tmp*` siblings, and the prepared database is renamed into the live path. If installation fails, the new file and its sidecars are removed and the aside files are moved back; if there was no prior DB, the failed replacement is removed. The aside files are deleted after a successful install. Staged packages and prepared databases are cleared only after successful installation.

## Failure and operational boundaries

Malformed keys, unsupported schema, wrong key/tag, bad manifest/inventory, oversized/truncated package, checksum mismatch, or SQLite corruption fail with `BackupException` before live replacement. Temporary workspaces delete decrypted/archive/database intermediates on disposal. `SqliteBackupManager` does not itself pause other processes; API/Worker/Webhook coordination is provided by [`SqliteRestoreMaintenanceControl`](SqliteRestoreMaintenanceControl.md) and the API restore coordinator.

See [backup and restore operations](../../../MAINTENANCE.md#database-backups) and [`IBackupManager`](../../NocIfc.Application/Abstractions/BackupRestore/IBackupManager.md).
