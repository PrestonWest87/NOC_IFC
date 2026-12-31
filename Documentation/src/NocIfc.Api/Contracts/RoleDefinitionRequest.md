# `NocIfc.Api/Contracts/RoleDefinitionRequest.cs`

**Source:** [`src/NocIfc.Api/Contracts/RoleDefinitionRequest.cs`](../../../../src/NocIfc.Api/Contracts/RoleDefinitionRequest.cs)

## Role-write body

Binds `name`, `permissions` (permission IDs), and `site_types`. Null lists default to empty arrays. `ToInput()` preserves nullable entries so [`RoleCommands`](../../NocIfc.Application/Features/Identity/RoleCommands.md) can reject malformed or unknown IDs and enforce delegation limits. See [role API](../../../reference/API.md).
