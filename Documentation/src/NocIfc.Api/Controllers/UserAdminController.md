# `NocIfc.Api/Controllers/UserAdminController.cs`

**Source:** [`src/NocIfc.Api/Controllers/UserAdminController.cs`](../../../../src/NocIfc.Api/Controllers/UserAdminController.cs)

## Route and permission layers

Base route `/api/v1/user-admin`; class requires Settings & Admin page and Users & Roles tab. Account/invitation mutation and user directory/assignable-role reads require `Action: Manage Users`; role definitions, site-type choices, and role create/update require `Action: Manage Roles`.

## User/account endpoints

- `POST display-accounts` creates an email-optional display account and returns its ID/type.
- `PUT users/{username}/role`, `PATCH users/{username}/status`, `POST users/{username}/revoke-sessions`, `POST users/{username}/administrator-reset`, `PUT users/{username}/profile`, and `PATCH users/{username}/account-type` delegate protected-account, caller delegation, validation, audit, hash, and session invalidation rules to `UserAdminCommands`.
- `GET users` returns the sanitized directory. `GET roles` returns only assignable roles for this caller.
- `GET role-definitions` returns role grants for role editing; `GET site-types` returns the current merge of stored/default site types.
- `POST roles` and `PUT roles/{name}` create/update custom roles through `RoleCommands`; the command enforces canonical grant catalog and prevents delegation beyond caller authority.

User actions map not-found to 404 and command errors to their status. Permission-denied application exceptions return structured 403 detail; role-command permission denials preserve the `Action: Manage Roles` key. Body validation for nullable fields is controller-local where compatibility requires it; general binding errors are produced by `FastApiValidationResponseFactory`.

Recovery queues and invitation lifecycle have dedicated controllers. See [User Administration API](../../../API.md), [`UserAdminCommands`](../../NocIfc.Application/Features/Identity/UserAdminCommands.md), and [`RoleCommands`](../../NocIfc.Application/Features/Identity/RoleCommands.md).
