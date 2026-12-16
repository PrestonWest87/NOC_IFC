# `NocIfc.Infrastructure/Persistence/Sqlite/SqliteRoleDirectory.cs`

**Source:** [`src/NocIfc.Infrastructure/Persistence/Sqlite/SqliteRoleDirectory.cs`](../../../../../src/NocIfc.Infrastructure/Persistence/Sqlite/SqliteRoleDirectory.cs)

## Contract

One adapter implements `IRoleDirectory` and `IRoleWriter` over `roles`, `role_permissions`, and `role_site_types`. `GetAllAsync` returns roles in ID order with their permission IDs and site types. `CreateAsync` inserts only if no role has the same name case-insensitively. `UpdateAsync` replaces a role's grants by exact name.

Both writes run in one transaction with an `account_audit_events` row (`role_created`/`role_updated`, actor, role, permissions added and removed, site types). `UpdateAsync` also checks that an active `system.admin` holder remains (`SqliteRoleAssignments.EnsureAdministratorRemainsAsync`) and otherwise throws `LastAdministratorException` before committing. `DeleteAsync` counts `user_roles` assignments and pending (unused, unrevoked, unexpired) `registration_invites` naming the role and returns `InUse` with both counts if either is non-zero; otherwise it deletes the role's permissions, site types, and row, re-checks the last-administrator floor, and audits `role_deleted` with the removed permissions, all in one transaction. Permission validation and delegation live in [`RoleCommands`](../../../NocIfc.Application/Features/Identity/RoleCommands.md).
