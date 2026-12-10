# `NocIfc.Api/Contracts/UserAdminRequests.cs`

**Source:** [`src/NocIfc.Api/Contracts/UserAdminRequests.cs`](../../../../src/NocIfc.Api/Contracts/UserAdminRequests.cs)

## User-management request bodies

The file defines JSON-boundary classes for display-account creation, individual invitation, role/status/reset/profile/account-type mutations, and review decisions:

| Type | Wire fields |
|---|---|
| `DisplayAccountRequest` | username, password, role, full_name |
| `IndividualInviteRequest` | username, email, role, full_name, ttl_hours (default 72) |
| `RoleChangeRequest` | role (legacy single-role alias) |
| `RolesChangeRequest` | roles (full replacement list) |
| `UserStatusRequest` | nullable `is_active` |
| `AdministratorResetRequest` | `new_password` |
| `UserIdentityRequest` | `full_name`, `job_title`, `contact_info` |
| `AccountTypeRequest` | `account_type` |
| `ReviewDecisionRequest` | nullable `approve`, `reason` (default empty) |

Each property explicitly preserves the legacy snake_case JSON name. Nullable required-looking fields let controller/application validation return the existing compatibility error shape. This file does not hash passwords, authorize the actor, or enforce protected-account/delegated-grant rules; those live in `UserAdminCommands`/`RoleCommands`.
