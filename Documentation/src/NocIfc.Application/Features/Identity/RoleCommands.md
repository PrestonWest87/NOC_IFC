# `RoleCommands`

**Source:** [`src/NocIfc.Application/Features/Identity/RoleCommands.cs`](../../../../../src/NocIfc.Application/Features/Identity/RoleCommands.cs)

## Purpose

Creates, updates, and deletes roles while enforcing permission-catalog validity and delegation limits.

## Execution and invariants

1. `Prepare` trims a 1–64 character role name and removes duplicate permission IDs and site types.
2. `EnsureDelegation`: actors without `system.admin` may grant only IDs and site types they hold.
3. Update rejects route/body name changes, and actors without `system.admin` cannot edit a role that holds it.
4. Newly added permission IDs must exist in `PermissionCatalog`; IDs the role already stores are preserved even if the catalog no longer has them. Site types must be in the merged site-type catalog or already on the role.
5. The writer receives the actor ID for auditing; updates enforce the last-administrator floor.
6. `DeleteAsync` refuses built-in roles (400) and, for actors without `system.admin`, roles holding it (403 with `Permission = system.admin`); the writer refuses roles still assigned or named by pending invitations, which becomes a 409 naming the counts. A missing role returns `false`.

## Results and errors

Writer conflicts/missing roles return `false`. Invalid shape/grants raise `RoleCommandException`; delegation failures set `PermissionDenied` and status 403. `LastAdministratorException` propagates to a 409.
