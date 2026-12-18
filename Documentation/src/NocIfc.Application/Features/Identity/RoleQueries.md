# `RoleQueries`

**Source:** [`src/NocIfc.Application/Features/Identity/RoleQueries.cs`](../../../../../src/NocIfc.Application/Features/Identity/RoleQueries.cs)

## Purpose

Returns role choices appropriate to the authenticated actor.

## Contract

`ListAssignableRolesAsync` hides administrator and elevated user/recovery roles from non-administrators. `ListRoleDefinitionsAsync` hides only the administrator role from non-administrators so the role-management UI can inspect other definitions. Both queries require an authenticated actor and use `IRoleDirectory`.
