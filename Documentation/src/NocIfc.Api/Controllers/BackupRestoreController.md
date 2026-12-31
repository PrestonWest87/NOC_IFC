# `NocIfc.Api/Controllers/BackupRestoreController.cs`

**Source:** [`src/NocIfc.Api/Controllers/BackupRestoreController.cs`](../../../../src/NocIfc.Api/Controllers/BackupRestoreController.cs)

## Route and access

Base `/api/v1/admin`; class requires `page.admin`, `tab.admin.backup`, and `backup.manage`. This file intentionally hosts both legacy partial backup tools and current full encrypted backup/restore APIs.

## Legacy partial data tools

`GET backup`/`POST restore`, `GET export-all`/`POST import-all`, and `POST upload-db` use `IBackupDataStore`; they do not represent full backup or replace the live database. `import-all` removes `_merge` from a cloned JSON object before table import. `.db` upload requires a filename ending `.db`, enforces `BACKUP_MAX_BYTES`, writes a private temp file, imports allowlisted rows, and deletes the temp in `finally`.

## Encrypted full backup operations

Status/list/create/download-link/download/delete and staged upload/list/delete/restore are backed by `IBackupManager`. Create snapshots are manual and attributed to authenticated username. Downloads disable caching; the short-lived `noc_backup_download` cookie is scoped to the exact download path, HttpOnly, SameSite Strict, Secure for HTTPS/forwarded HTTPS, and expires after 60 seconds. `SessionAuthenticationMiddleware` accepts it only on a matching backup download route.

`POST backups/staged` reads the `multipart/form-data` body with `MultipartReader` and passes the `file` section straight to the manager. It does not bind `IFormFile`, which would first buffer the whole upload to `ASPNETCORE_TEMP`. Synchronous body reads are enabled for that request only. The optional `X-Backup-Upload-Id` header correlates browser diagnostics with server logs; the server also records its HTTP trace ID, request content length, actual file bytes, and elapsed time. It returns 202 after the encrypted package is queued; the separate `restore-preparer` migrator container verifies and prepares it. `POST backups/staged/{id}/restore` returns 202 only for a ready stage and delegates quiescing/install to `RestoreCoordinator`; an unprepared stage returns 409. Active restore state is public through `GET /restore-status/active`, which drives the site-wide notice.

The manager performs encryption, package/SQLite validation, schema migration in the preparer worker, restored-credential invalidation, and staged cleanup. This controller never copies uploaded bytes into the live database or runs migrations. See [Backup/Restore API](../../../reference/API.md), [`SqliteBackupManager`](../../NocIfc.Infrastructure/BackupRestore/SqliteBackupManager.md), and [maintenance restore](../../../operations/MAINTENANCE.md).
