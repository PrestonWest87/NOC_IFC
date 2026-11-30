# `RoleCommands`

**Source:** [`src/NocIfc.Application/Features/Identity/RoleCommands.cs`](../../../../../src/NocIfc.Application/Features/Identity/RoleCommands.cs)

## Purpose

Creates and updates custom roles while enforcing permission-catalog validity and delegated-grant boundaries.

## Execution and invariants

1. `Prepare` trims a 1–64 character role name and normalizes page/action/site-type arrays by removing duplicate strings.
2. `EnsureDelegation` allows administrators to assign catalog grants; non-administrators may grant only pages, actions, and site types already in their own role.
3. Page/action keys must exist in the embedded `PermissionCatalog`; site types must exist in the merged site-type catalog.
4. Update rejects built-in administrator roles and route/body name changes. Existing grants are retained as known values during validation so legacy/custom entries can be edited without silently discarding them.

## Results and errors

Writer conflicts/missing roles return `false`. Invalid shape/grants raise `RoleCommandException`; permission-boundary failures set `PermissionDenied` and status 403 for the API adapter.
