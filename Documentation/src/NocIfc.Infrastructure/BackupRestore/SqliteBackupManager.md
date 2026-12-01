# `NocIfc.Infrastructure/BackupRestore/SqliteBackupManager.cs`

**Source:** [`src/NocIfc.Infrastructure/BackupRestore/SqliteBackupManager.cs`](../../../../src/NocIfc.Infrastructure/BackupRestore/SqliteBackupManager.cs)

## Public operations and storage layout

Implements `IBackupManager` for full SQLite snapshot, encryption, upload staging, validation, download, retention, and restore. Backups live beside the configured database under `backups/`; staged packages live under `backups/staged/`. Paths are private on Unix (directory 0700, file 0600). A process-shared `.backup.lock` opened with exclusive sharing serializes create/stage/restore operations.

- `GetStatus` reports key readiness, effective byte bound, and the Sunday 00:00 `America/Chicago` scheduled policy.
- `CreateBackup` accepts only `manual`/`scheduled`, takes an online SQLite snapshot, writes a no-compression ZIP containing the full database plus strict manifest, encrypts it, atomically renames the completed file into place, and prunes scheduled backups to the newest three. Manual and pre-restore safety files are not pruned automatically.
- `ListBackups` validates filename/regular-file shape and sorts by timestamp embedded in the name; `OpenBackupRead` streams a validated file path. `DeleteBackup` refuses scheduled packages.
- `StageUpload` streams the upload to a private temporary file, enforces the byte cap, authenticates/decrypts and validates the package, checks SQLite integrity/current schema, then moves it into the staged directory. `ValidateStagedBackup` revalidates; `ClearStagedBackups` removes only matching regular staged files.
- `RestoreStagedBackup` requires the caller's maintenance confirmation, revalidates again, invalidates restored capabilities, verifies integrity, creates a pre-restore safety backup, and installs the new file with rollback handling. Its optional progress callback reports validation, safety-backup, rollback, and install phases.

## Package format and cryptographic invariants

Format version 1 starts with magic `NOCIFCBK`, a bounded JSON header, and AES-256-GCM records. Plaintext ZIP bytes are encrypted in 1 MiB chunks. Each record uses a 12-byte nonce made from an 8-byte random prefix plus a monotonically increasing 32-bit chunk index; the exact header frame, record type, and index are authenticated as AAD. An authenticated empty final record detects truncation/reordering. Keys are selected by key ID from `BACKUP_ENCRYPTION_KEYS` (JSON map of IDs to exactly 32-byte/64-hex-character keys); `BACKUP_ENCRYPTION_ACTIVE_KEY_ID` selects new writes while old IDs remain available for reads. Key ID format is 1–64 `[A-Za-z0-9_.-]` characters.

The archive manifest checks format/kind/category/timestamp, exact file inventory, table inventory/count, file sizes, and lowercase SHA-256 digests. Entry paths must be relative slash paths with no `..`, backslashes, directories, duplicate names, or compressed entries. The manifest is limited to 1 MiB and the header to 16 KiB. Both encrypted and decrypted payloads use `BACKUP_MAX_BYTES` (10 GiB default, 100 GiB hard maximum); the database file is bounded again while streaming and `PRAGMA integrity_check` must return `ok`.

Current backups include the database only. Legacy manifests may include `model/ml_model.pkl`; the entry is size/hash checked and then discarded, never restored as an active model. The archive is not a general-purpose ZIP importer.

## Snapshot and restore safety

`CreateSqliteSnapshot` uses `SqliteConnection.BackupDatabase` with a 60-second SQLite busy timeout so committed WAL content is included consistently. The snapshot is integrity-checked and its complete non-internal table-name inventory and SHA-256 are recorded.

Staging and restore migrate the extracted temporary database with [`DatabaseMigrator`](../Persistence/EntityFramework/DatabaseMigrator.md): Python-era packages at Alembic `20261125_0025` are adopted, including the specifically recognized legacy schema variant. EF packages receive pending migrations. Packages at older Alembic revisions, or with unrecognized schemas/data, are rejected at upload with the migrator's reason; the uploaded archive and live database are not modified by compatibility validation. `InvalidateRestoredCredentials` runs inside the restored database before installation: it clears legacy session tokens, deletes `user_sessions`, revokes unused registration invites, consumes unused password-reset tokens, and invalidates pending recovery-email verification tokens. Audit history and other business rows remain intact.

If the live DB exists, a separate encrypted pre-restore manual safety snapshot is created before replacement. The verified database and a rollback SQLite copy are prepared as temporary siblings; WAL/SHM/journal sidecars are removed before atomic replacement. If installation fails after touching the live path, the rollback file is moved back; if there was no prior DB, the failed replacement is removed. Staged packages are cleared only after successful installation.

## Failure and operational boundaries

Malformed keys, unsupported schema, wrong key/tag, bad manifest/inventory, oversized/truncated package, checksum mismatch, or SQLite corruption fail with `BackupException` before live replacement. Temporary workspaces delete decrypted/archive/database intermediates on disposal. `SqliteBackupManager` does not itself pause other processes; API/Worker/Webhook coordination is provided by [`SqliteRestoreMaintenanceControl`](SqliteRestoreMaintenanceControl.md) and the API restore coordinator.

See [backup and restore operations](../../../MAINTENANCE.md#database-backups) and [`IBackupManager`](../../NocIfc.Application/Abstractions/BackupRestore/IBackupManager.md).
