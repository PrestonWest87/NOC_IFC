# `RoleQueries`

**Source:** [`src/NocIfc.Application/Features/Identity/RoleQueries.cs`](../../../../../src/NocIfc.Application/Features/Identity/RoleQueries.cs)

## Purpose

Returns role choices appropriate to the authenticated actor.

## Contract

`ListAssignableRolesAsync` hides elevated roles (`system.admin` or identity-management abilities) from actors without `system.admin`. `ListRoleDefinitionsAsync` hides only roles holding `system.admin` from non-administrators so the role-management UI can inspect other definitions. Both queries require an authenticated actor and use `IRoleDirectory`.
