# `AuthenticationService`

**Source:** [`src/NocIfc.Application/Features/Identity/AuthenticationService.cs`](../../../../../src/NocIfc.Application/Features/Identity/AuthenticationService.cs)

## Purpose

Coordinates credential verification, session issuance/revocation, profile/theme/clock-format/starred-view updates, invitation validation, and registration.

## Authentication and registration flow

`AuthenticateAsync` follows these steps:

1. Load active credentials and verify the stored password hash.
2. Create a 32-byte random session token with `CapabilityTokenHash.CreateToken()`.
3. Send only the token's SHA-256 hash to the store. The store atomically saves login/activity and session data.
4. Apply full catalog grants to administrator roles.

`CompleteRegistrationAsync` validates the invitation token hash before hashing the new password. It then atomically consumes the invitation and creates the user and session. The session is stored as a hash.

`RevokeSessionAsync` hashes the presented token before deleting it. Sessions issued before hashing no longer match and are purged by database maintenance.

## Profile invariants

Password changes require the old password and a 12-character minimum; password hashing is delegated to `IPasswordHasher`. Themes are restricted to `ValidThemes`. Profile strings are trimmed before persistence. `UpdateFavoritesAsync` replaces the starred-view list after the checks described in [`FavoriteView`](../../../NocIfc.Domain/Identity/FavoriteView.md) (at most `MaxFavorites` = 50, in-app paths only, no duplicate links); a rejected list or inactive user raises `ArgumentException` and nothing is saved. `GetCurrentUserAsync` reloads the account and reapplies administrator grants. Existing bcrypt formats remain verifiable through `IPasswordVerifier`.

`FailedLoginAlertText.Format` produces a plain-text alert with sanitized/JSON-escaped usernames and never includes passwords.
