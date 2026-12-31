# `NocIfc.Infrastructure/Persistence/Sqlite/SqliteRoleDirectory.cs`

**Source:** [`src/NocIfc.Infrastructure/Persistence/Sqlite/SqliteRoleDirectory.cs`](../../../../../src/NocIfc.Infrastructure/Persistence/Sqlite/SqliteRoleDirectory.cs)

## Contract

One adapter implements `IRoleDirectory` and `IRoleWriter` over `roles`, `role_permissions`, and `role_site_types`. `GetAllAsync` returns roles in ID order with their permission IDs and site types. `CreateAsync` inserts only if no role has the same name case-insensitively. `UpdateAsync` replaces a role's grants by exact name.

`CreateAsync` and `UpdateAsync` run in one transaction. Each writes an `account_audit_events` row with event type `role_created` or `role_updated`, actor, role, permissions added/removed, and site types.

`UpdateAsync` checks that an active `system.admin` holder remains by calling `SqliteRoleAssignments.EnsureAdministratorRemainsAsync`. If not, it throws `LastAdministratorException` before commit.

`DeleteAsync` counts assignments in `user_roles` and pending invitations in `registration_invites`. A pending invitation is unused, unrevoked, and unexpired. If either count is non-zero, the method returns `InUse` with both counts.

Otherwise, `DeleteAsync` removes the role's permissions, site types, and row. It re-checks the last-administrator floor and writes a `role_deleted` audit event with the removed permissions. These operations run in one transaction.

[`RoleCommands`](../../../NocIfc.Application/Features/Identity/RoleCommands.md) handles permission validation and delegation.
