# `RoleAccessPolicy`

**Source:** [`src/NocIfc.Application/Features/Identity/RoleAccessPolicy.cs`](../../../../../src/NocIfc.Application/Features/Identity/RoleAccessPolicy.cs)

## Purpose

Defines which roles only full administrators may assign, edit, or manage users of.

## Contract

`GrantsSystemAdmin` is true when a role holds `system.admin`. `IsElevatedRole` is true when a role holds `system.admin` or any of `identity.users.manage`, `identity.roles.manage`, `identity.roles.delete`, `identity.recovery.review`, `identity.recovery-email.approve`. `BuiltInRoleNames` lists the roles `DatabaseSeeder` recreates at startup (`admin`, `analyst`, `viewer`, `user-admin`); they cannot be deleted. That list protects seeded data; it is not used for authorization. `RoleCommands`, `RoleQueries`, and `UserAdminCommands` use these rules; nothing checks role names.
