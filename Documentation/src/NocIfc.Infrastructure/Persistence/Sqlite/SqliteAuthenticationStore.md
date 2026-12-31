# `NocIfc.Infrastructure/Persistence/Sqlite/SqliteAuthenticationStore.cs`

**Source:** [`src/NocIfc.Infrastructure/Persistence/Sqlite/SqliteAuthenticationStore.cs`](../../../../../src/NocIfc.Infrastructure/Persistence/Sqlite/SqliteAuthenticationStore.cs)

## Port and operations

Implements `IAuthenticationStore` over `users`, `roles`, `user_sessions`, `registration_invites`, and pending `email_change_requests`.

- `FindCredentialsAsync` returns user ID/name/hash/active state for a username; it does not verify the password.
- `CreateSessionAsync` transactionally updates sign-in/activity timestamps only when the user remains active and the previously read password hash still matches, inserts the opaque supplied session token, loads the sanitized login profile/role grants, and commits. A concurrent disable/hash change returns `null` without issuing a session.
- `GetCurrentUserAsync` uses the common active-user reader; `RevokeSessionAsync` deletes the user-scoped session row. Session methods receive and store only the token hash; registration no longer writes `users.session_token`.
- `UpdateFavoritesAsync` stores the whole starred-view list as JSON in `users.favorites`.
- `UpdateThemeAsync`, `UpdateClockFormatAsync`, `UpdateFavoritesAsync`, `GetPasswordHashAsync`, and `UpdateProfileAsync` operate only on active accounts. A password change includes `expectedPasswordHash` in the update predicate so a concurrent password change cannot be overwritten.
- `GetRegistrationInviteAsync` validates a token hash against unused, unrevoked, unexpired invitations.
- `CompleteRegistrationAsync` rechecks and consumes the invitation inside one transaction, creates an individual account with its email already verified, inserts the first session, and returns the resolved current-user payload. A duplicate username consumes the invite and commits before returning a registration error; competing consumption returns `null`.

## User projection and time handling

Registration completion assigns the invitation's role through `user_roles`. `ReadUserAsync` loads role names, effective permission IDs, site types, favorites, clock preference, and the newest pending email-change request. It computes recovery-email state (`exempt`, `pending_approval`, `pending_verification`, `verified`, `unverified`, or `missing`); display accounts never expose a pending recovery address. JSON grant fields and `favorites` use [`SqliteJson`](SqliteJson.md), which maps malformed JSON to empty lists. Database timestamps are serialized in invariant microsecond format and parsed as unspecified local-wall values for the application layer to interpret consistently.

## Related code

- [`AuthenticationService`](../../../NocIfc.Application/Features/Identity/AuthenticationService.md) verifies hashes and owns token generation/policy.
- [`SqliteUserSessionResolver`](SqliteUserSessionResolver.md) resolves every API request against current persisted grants.
- [Authentication endpoints](../../../../reference/API.md) document public/protected routes and responses.
