# `NocIfc.Infrastructure/Persistence/Sqlite/SqliteUserAdminStore.cs`

**Source:** [`src/NocIfc.Infrastructure/Persistence/Sqlite/SqliteUserAdminStore.cs`](../../../../../src/NocIfc.Infrastructure/Persistence/Sqlite/SqliteUserAdminStore.cs)

## Responsibility

Implements `IUserAdminStore` for invitations, display-account creation, administrator account changes, session revocation, and password resets. State changes use explicit SQLite transactions and write `account_audit_events` before commit.

## Invitation operations

- `CreateRegistrationInviteAsync` checks username/email conflicts, pending email-recovery conflicts, target role existence, and another live invite using the same address. It consumes older active invites for the same username, clamps TTL to 1–336 hours, stores only a supplied token hash, and creates an email-bound `individual` invite.
- `GetPendingInvitationsAsync` returns unused, unrevoked, unexpired invitations newest first; raw token hashes are not returned.
- `RevokeInvitationAsync` only marks an unused/unrevoked invite revoked and audits the actor/username. `GetPublicAppUrlAsync` reads the current public URL from the first `system_config` row for link generation by its caller.
- `CreateDisplayAccountAsync` performs case-insensitive username and role checks, inserts an email-less active `display` account with default shift/theme, and audits the role/actor.

## Account mutation operations

`FindTargetAsync` snapshots target ID/username/role/account type/email/verification state. Mutations use `id` and the expected old role as a compare-and-set predicate so a stale target cannot change a different/current account state.

- `ReplaceRolesAsync` replaces the user's `user_roles` rows, clears the legacy session token, deletes all `user_sessions`, rejects the change if no active `system.admin` holder would remain (`LastAdministratorException`, rolled back), and audits `from`/`to`/`added`/`removed` roles. Deactivation applies the same last-administrator check.
- Every target write is guarded by the target's sorted role set read in `FindTargetAsync` (`SqliteRoleAssignments.RoleSetSql`), so a delegated manager cannot act on a user who was just made elevated.
- `SetActiveAsync(false)` disables and revokes sessions; reactivation retains the current legacy token and does not recreate sessions. Both changes are audited.
- `RevokeSessionsAsync` clears both session mechanisms and audits.
- `AdministratorResetAsync` changes password hash, clears/deletes sessions, consumes outstanding unused reset tokens, and audits.
- `UpdateIdentityAsync` changes full name/job title/contact info and audits.
- `SetAccountTypeAsync` changes account type, revokes sessions when the value changes, and audits old/new values. Address/recovery-email policy and protected-account checks remain in `UserAdminCommands`.

## Storage details

Invite/user/audit data are parameterized; timestamps use invariant microsecond text. Audit detail contains IDs and decision metadata, not password or token values. Helper methods provide parameterized existence checks, invite expiration lookup, session deletion, and transaction-scoped audit insertion. The application layer owns authorization, validation, password hashing, and notification delivery.
