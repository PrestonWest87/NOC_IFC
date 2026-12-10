# `NocIfc.Infrastructure/Persistence/Sqlite/SqliteRoleAssignments.cs`

**Source:** [`src/NocIfc.Infrastructure/Persistence/Sqlite/SqliteRoleAssignments.cs`](../../../../../src/NocIfc.Infrastructure/Persistence/Sqlite/SqliteRoleAssignments.cs)

## Purpose

Shared SQL for the identity stores:

- `RoleSetSql(userIdColumn)`, `PermissionSetSql`, `SiteTypeSetSql`: correlated subqueries returning a user's sorted role names, distinct permission IDs, or distinct site types joined with `char(31)` (NULL when empty); `ParseRoleSet` splits them.
- `RoleSetKey(roles)`: the same encoding in C#, used as an optimistic-concurrency guard on user-admin writes.
- `ReplaceUserRolesAsync`: replaces a user's `user_roles` rows by role name inside the caller's transaction.
- `EnsureAdministratorRemainsAsync`: throws `LastAdministratorException` when no active user holds `system.admin`; call after a write and before commit.
