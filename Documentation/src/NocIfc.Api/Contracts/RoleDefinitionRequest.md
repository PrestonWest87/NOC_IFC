# `NocIfc.Api/Contracts/RoleDefinitionRequest.cs`

**Source:** [`src/NocIfc.Api/Contracts/RoleDefinitionRequest.cs`](../../../../src/NocIfc.Api/Contracts/RoleDefinitionRequest.cs)

## Role-write body

`RoleDefinitionRequest` binds `name`, `allowed_pages`, `allowed_actions`, and `allowed_site_types`; unknown JSON properties are not rejected by this class. Null lists default to empty arrays. `ToInput()` preserves nullable entries so `RoleCommands` can reject malformed/unknown grants and enforce caller-delegation limits against the canonical permission catalog.

This DTO does not decide which roles are protected or assignable. `UserAdminController` applies the role-management action and calls the command. See [role API](../../../API.md) and [`RoleCommands`](../../NocIfc.Application/Features/Identity/RoleCommands.md).
