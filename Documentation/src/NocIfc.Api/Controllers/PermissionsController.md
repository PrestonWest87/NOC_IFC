# `NocIfc.Api/Controllers/PermissionsController.cs`

**Source:** [`src/NocIfc.Api/Controllers/PermissionsController.cs`](../../../../src/NocIfc.Api/Controllers/PermissionsController.cs)

## Endpoint

`GET /api/v1/permissions/catalog` returns the canonical `PermissionCatalog.Value` JSON. There is no controller-level permission filter; `SessionAuthenticationMiddleware` still requires an authenticated session because this route is not public. The payload is read-only and used by the Users & Roles editor to render page/tab/action choices.

Role-write APIs independently require their management grant and validate proposed values against the same catalog; catalog visibility does not authorize role changes. The shared catalog is `contracts/permission_catalog.json`, adapted by `NocIfc.Application.Features.Identity.PermissionCatalog`. See [permission contract](../../../administration/PERMISSIONS.md).
