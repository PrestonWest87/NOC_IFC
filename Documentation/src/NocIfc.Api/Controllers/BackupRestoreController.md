# `NocIfc.Api/Controllers/BackupRestoreController.cs`

**Source:** [`src/NocIfc.Api/Controllers/BackupRestoreController.cs`](../../../../src/NocIfc.Api/Controllers/BackupRestoreController.cs)

## Route and access

Base `/api/v1/admin`; class requires built-in administrator. This file intentionally hosts both legacy partial backup tools and current full encrypted backup/restore APIs.

## Legacy partial data tools

`GET backup`/`POST restore`, `GET export-all`/`POST import-all`, and `POST upload-db` use `IBackupDataStore`; they do not represent full backup or replace the live database. `import-all` removes `_merge` from a cloned JSON object before table import. `.db` upload requires a filename ending `.db`, enforces `BACKUP_MAX_BYTES`, writes a private temp file, imports allowlisted rows, and deletes the temp in `finally`.

## Encrypted full backup operations

Status/list/create/download-link/download/delete and staged upload/list/delete/restore are backed by `IBackupManager`. Create snapshots are manual and attributed to authenticated username. Downloads disable caching; the short-lived `noc_backup_download` cookie is scoped to the exact download path, HttpOnly, SameSite Strict, Secure for HTTPS/forwarded HTTPS, and expires after 60 seconds. `SessionAuthenticationMiddleware` accepts it only on a matching backup download route.

`POST backups/staged` reads the `multipart/form-data` body with `MultipartReader` and passes the `file` section straight to the manager. It does not bind `IFormFile`, which would first buffer the whole upload to `ASPNETCORE_TEMP`. Synchronous body reads are enabled for that request only. The optional `X-Backup-Upload-Id` header correlates browser diagnostics with server logs; the server also records its HTTP trace ID, request content length, actual file bytes, and elapsed time. The server size limit is 100 GiB; manager validation then applies the configured maximum. `POST backups/staged/{id}/restore` returns 202 and delegates quiescing/install to `RestoreCoordinator`; invalid package maps 404, concurrent restore 409, and unexpected coordinator startup failure a generic 500. Progress is polled via the separate public restore-status capability endpoint.

The manager performs encryption, ZIP/manifest/integrity validation, schema-head check, rollback, restored-credential invalidation, and staged cleanup. This controller never copies uploaded bytes into the database or runs migrations. See [Backup/Restore API](../../../API.md), [`SqliteBackupManager`](../../NocIfc.Infrastructure/BackupRestore/SqliteBackupManager.md), and [maintenance restore](../../../MAINTENANCE.md).
