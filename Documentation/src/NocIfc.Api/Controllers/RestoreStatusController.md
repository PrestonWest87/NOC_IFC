# `NocIfc.Api/Controllers/RestoreStatusController.cs`

**Source:** [`src/NocIfc.Api/Controllers/RestoreStatusController.cs`](../../../../src/NocIfc.Api/Controllers/RestoreStatusController.cs)

## Public progress capability

`POST /api/v1/restore-status` is in the middleware's explicit public-route allowlist so the browser can poll after restore has revoked its session. It reads a `restore_id` string from the JSON body and asks `IRestoreMaintenanceControl` for progress. A missing/invalid/expired ID returns 404; a valid progress record maps through `RestoreStatusResponse`.

The restore ID is an unguessable GUID capability, status records expire after 24 hours, and response does not return database rows or credentials. Start authorization remains administrator-only in `BackupRestoreController`. Keep this endpoint public only for progress polling and avoid adding arbitrary restore operations here.
