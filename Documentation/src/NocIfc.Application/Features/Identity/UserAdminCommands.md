# `UserAdminCommands`

**Source:** [`src/NocIfc.Application/Features/Identity/UserAdminCommands.cs`](../../../../../src/NocIfc.Application/Features/Identity/UserAdminCommands.cs)

## Purpose

Applies administrator and delegated-user rules to invitations, display accounts, roles, status, profile identity, sessions, and assisted resets.

## Main operations

- Invitation creation validates username/email/role/TTL, checks delegated role assignability, hashes a random one-time token, and returns the raw token only to the API notification layer. Resend creates a new invite; revoke persists actor/time.
- Display accounts require a 12–256 character password and are hashed before persistence. Administrator reset uses the same bound and denies delegated resets of individual accounts that must use reviewed recovery.
- `ReplaceRolesAsync` (and the single-role `ChangeRoleAsync` wrapper used by the legacy admin API) validates up to 32 role names, requires each to exist and be assignable by the actor (only `system.admin` holders may assign elevated roles), and lets the store enforce the last-administrator floor.
- Role/status/identity/session operations first load the target and enforce manageable-target rules: actors without `system.admin` cannot manage a user holding any elevated role (`RoleAccessPolicy`). Profile text and role/account type have explicit length/value bounds.
- `GetPublicAppUrlAsync` delegates to the store; URL trust/permission policy belongs to application settings and the API boundary.

Expected validation/authorization failures raise `UserAdminCommandException` with a status and optional scope/permission for structured HTTP mapping.
