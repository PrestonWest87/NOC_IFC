# `NocIfc.Api/Contracts/RoleResponse.cs`

**Source:** [`src/NocIfc.Api/Contracts/RoleResponse.cs`](../../../../src/NocIfc.Api/Contracts/RoleResponse.cs)

## Role projection

`RoleResponse` serializes `id`, `name`, `permissions` (IDs), `site_types`, and `unknown_permissions` (stored IDs missing from the current catalog, kept on update). Callers obtain assignable roles through `RoleQueries`. The DTO is shared by the Users & Roles routes and the legacy admin role alias.
