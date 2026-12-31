# `NocIfc.Api/Authorization/PermissionFilters.cs`

**Source:** [`src/NocIfc.Api/Authorization/PermissionFilters.cs`](../../../../src/NocIfc.Api/Authorization/PermissionFilters.cs)

## Filter types

- `RequirePageAttribute(id)` and `RequireAnyPageAttribute(ids)` check page permission IDs.
- `RequireActionAttribute(id)` and `RequireAnyActionAttribute(ids)` check tab or ability IDs.
- `RequireAnyAttribute(ids)` accepts any of a mix of page, tab, and ability IDs, for routes shared by a page and an area permission (for example Resource Allocation reads that also serve Administration). Its denial scope is `page` when every ID is a page, otherwise `action`.
- Base `PermissionFilterAttribute` validates IDs at attribute construction: an ID missing from `PermissionCatalog`, or a non-page ID on a page filter (and the reverse, except for `RequireAny`), fails at startup instead of silently creating a grant.

Every filter reads the request-scoped user from `AuthenticatedUserContext` and asks `user.Access.HasAny(ids)`. No user yields a structured 401. Administrators pass because their access already contains every ID.

## Denials

`PermissionResponses.Denied` returns 403 `detail` with `code=permission_denied`, `scope` (`page`, `tab` when every listed ID is a tab, otherwise `action`), `permission` (missing ID or IDs joined by ` or `), `label` (catalog display text), and `message`. Sessions are kept. `LogDenied` writes one Warning per denial with the user ID and name, missing permission, and `METHOD path`; denials are never written to the audit log.

Site-type filtering is not implemented by these attributes; use cases check `user.Access.CanAccessSiteType`. See [Permissions](../../../administration/PERMISSIONS.md).
