# `NocIfc.Api/Controllers/RestoreStatusController.cs`

**Source:** [`src/NocIfc.Api/Controllers/RestoreStatusController.cs`](../../../../src/NocIfc.Api/Controllers/RestoreStatusController.cs)

## Public progress capability

`GET /api/v1/restore-status/active` returns only active state/message/percent and is public so every SPA client can display the maintenance notice, including after the API temporarily becomes unavailable. If a maintenance fence remains without its active request file, it returns a generic active notice rather than hiding the service gate. `POST /api/v1/restore-status` remains public so the browser can poll after restore has revoked its session; it reads a `restore_id` string from the JSON body and asks `IRestoreMaintenanceControl` for progress. A missing/invalid/expired ID returns 404; a valid progress record maps through `RestoreStatusResponse`.

The restore ID is an unguessable GUID capability, detailed status records expire after 24 hours, and neither response returns database rows or credentials. Start authorization remains administrator-only in `BackupRestoreController`. Keep these routes public only for status/notice polling and avoid adding arbitrary restore operations here.
