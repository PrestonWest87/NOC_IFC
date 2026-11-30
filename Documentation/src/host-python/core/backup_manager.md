# `src/core/backup_manager.py`

**Source:** [`src/core/backup_manager.py`](../../../../src/core/backup_manager.py)

## Host backup/restore implementation

This module is retained for host-only offline maintenance and encrypted-package compatibility. The active API/Worker backup endpoints use the C# [`SqliteBackupManager`](../../NocIfc.Infrastructure/BackupRestore/SqliteBackupManager.md); the host implementation remains necessary for offline restore and older-package upgrade workflows.

The module snapshots all SQLite tables with the online backup API, verifies `PRAGMA integrity_check`, inventories tables, computes SHA-256, writes a versioned no-compression ZIP manifest, and encrypts the archive in 1 MiB AES-256-GCM records using the shared `NOCIFCBK` format. Key IDs/32-byte hex keys are configured through the host-only Pydantic settings; old key IDs must remain available to read existing packages. Maximum package size comes from `BACKUP_MAX_BYTES`.

Public management operations include `create_backup`, `validate_backup`, `list_backups`, strict `get_backup_path`, manual/pre-restore deletion/relabeling, staged upload/list/delete/clear/path resolution, and `restore_backup`. Archive members, manifest, exact payload set, sizes, hashes, tags, and SQLite table inventory are checked before use. Legacy classifier/model payloads are validated but never restored.

Offline restore requires `maintenance_confirmed=True` only after all writers are stopped; it upgrades the isolated snapshot to the current Alembic head, invalidates restored sessions/invites/reset/recovery capabilities, creates a pre-restore safety package, and atomically replaces the live DB with rollback copy and sidecar handling. This standalone module is not called by C# HTTP code. See [maintenance guide](../../../MAINTENANCE.md#database-backups) and [offline tools boundary](../../../../README_DEV_C.md#isolated-dev-c-compose).
