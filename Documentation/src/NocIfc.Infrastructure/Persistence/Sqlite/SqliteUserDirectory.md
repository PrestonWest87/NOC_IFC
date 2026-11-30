# `NocIfc.Infrastructure/Persistence/Sqlite/SqliteUserDirectory.cs`

**Source:** [`src/NocIfc.Infrastructure/Persistence/Sqlite/SqliteUserDirectory.cs`](../../../../../src/NocIfc.Infrastructure/Persistence/Sqlite/SqliteUserDirectory.cs)

## Directory projection

Implements `IUserDirectory.GetAllAsync` for administrator account management. It first loads usernames with unused, unrevoked, unexpired registration invites, then reads all users ordered by username with identity, role, active state, account type, creation/sign-in/activity timestamps, and the newest pending recovery-email change.

It computes recovery-email state from the pending change and verification state: `pending_approval`, `pending_verification`, `verified`, `exempt` (email-less display account), `missing`, or `unverified`. The pending destination email is included only for the authorized user-admin API projection. `HasPendingInvitation` is a case-insensitive username lookup against the preloaded invitation set. The query does not expose password hashes, session tokens, reset capabilities, or raw invite tokens.

`GetAllAsync` performs two reads on one connection but not a single explicit transaction; a concurrently created/revoked invite may race the directory snapshot. All mutation/audit behavior is owned by `SqliteUserAdminStore` and the application commands.
