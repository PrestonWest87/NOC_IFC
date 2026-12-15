# `NocIfc.Api/Authorization/PermissionFilters.cs`

**Source:** [`src/NocIfc.Api/Authorization/PermissionFilters.cs`](../../../../src/NocIfc.Api/Authorization/PermissionFilters.cs)

## Filter types

- `RequirePageAttribute` checks one canonical page grant.
- `RequireActionAttribute` checks one canonical action/tab grant.
- `RequireAnyPageAttribute` and `RequireAnyActionAttribute` accept one or more grants and pass when any is present.
- `RequireAdministratorAttribute` requires the built-in administrator override.
- Base `RequirePermissionAttribute` validates permission strings at attribute construction against `PermissionCatalog`; unknown literals fail fast rather than silently creating a new grant.

Every filter reads the request-scoped user from `AuthenticatedUserContext`. No user yields structured 401. Administrators bypass listed grants; non-admins are matched with ordinal/case-sensitive comparisons. Denials are structured 403 responses and do not clear sessions.

## Denial payloads

`PermissionResponses` returns `detail.code=permission_denied` plus `scope`, requested `permission`, and safe human text. Page checks use scope `page`; single action checks use `action`; any-action checks currently report scope `tab`; administrator checks report role scope `role`. Missing user uses `detail.code=unauthenticated`. The action/tab scope distinction is a compatibility/display label; server authorization remains enforced regardless of frontend visibility.

Site-type filtering is not implemented by these attributes; controllers/use cases pass the user's `AllowedSiteTypes` to their read/write adapters. See the [canonical permission catalog](../../../PERMISSIONS.md).
