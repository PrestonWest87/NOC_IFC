# `NocIfc.Api/Contracts/RoleResponse.cs`

**Source:** [`src/NocIfc.Api/Contracts/RoleResponse.cs`](../../../../src/NocIfc.Api/Contracts/RoleResponse.cs)

## Role projection

`RoleResponse` serializes role ID/name and the three grant lists (`allowed_pages`, `allowed_actions`, `allowed_site_types`). Its mapper copies `RoleDefinition`; it does not filter grants. Callers must obtain assignable-role definitions through `RoleQueries` or canonical definitions under the matching management permission. The DTO is shared by the new Users & Roles routes and legacy admin role alias.
