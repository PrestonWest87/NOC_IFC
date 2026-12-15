# `NocIfc.Infrastructure/Persistence/Sqlite/SqliteRoleDirectory.cs`

**Source:** [`src/NocIfc.Infrastructure/Persistence/Sqlite/SqliteRoleDirectory.cs`](../../../../../src/NocIfc.Infrastructure/Persistence/Sqlite/SqliteRoleDirectory.cs)

## Contract

One adapter implements both `IRoleDirectory` and `IRoleWriter` for the `roles` table. `GetAllAsync` preserves database ID order and deserializes pages/actions/site types using `SqliteJson`; malformed JSON is treated as an empty grant list. `CreateAsync` inserts only if a case-insensitive role name does not already exist. `UpdateAsync` changes grants by exact role name and returns whether exactly one row changed.

Grants are stored as JSON arrays in `allowed_pages`, `allowed_actions`, and `allowed_site_types`. The adapter does not validate permission keys or prevent self-escalation; [`RoleCommands`](../../../NocIfc.Application/Features/Identity/RoleCommands.md) applies canonical-catalog and caller-delegation checks before writes. The built-in admin override is resolved separately by the session resolver.
