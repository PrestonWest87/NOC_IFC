# `RoleDefinition`

**Source:** [`src/NocIfc.Domain/Identity/RoleDefinition.cs`](../../../../src/NocIfc.Domain/Identity/RoleDefinition.cs)

## Purpose

Represents one role: its ID, name, permission IDs, and site types.

## Contract

`Permissions` (catalog permission IDs) and `SiteTypes` are explicit grant lists stored in `role_permissions` and `role_site_types`. The name has no authorization meaning. The application validates newly added IDs against `contracts/permission_catalog.json` and applies delegation rules before persistence; this record itself does not authorize requests.
