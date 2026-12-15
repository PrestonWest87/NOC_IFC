# `AuthenticationService`

**Source:** [`src/NocIfc.Application/Features/Identity/AuthenticationService.cs`](../../../../../src/NocIfc.Application/Features/Identity/AuthenticationService.cs)

## Purpose

Coordinates credential verification, session issuance/revocation, profile/theme/clock-format/starred-view updates, invitation validation, and registration.

## Authentication and registration flow

`AuthenticateAsync` loads active credentials, verifies the stored hash, creates a 32-byte random session token with `CapabilityTokenHash.CreateToken()`, passes only its SHA-256 hash to the store to atomically persist login/activity and session data, then applies full catalog grants to administrator roles. `CompleteRegistrationAsync` validates the invitation token hash before hashing the new password and atomically consuming the invite/creating the user/session (also stored as a hash). `RevokeSessionAsync` hashes the presented token before deleting it. Sessions issued before hashing no longer match and are purged by database maintenance.

## Profile invariants

Password changes require the old password and a 12-character minimum; password hashing is delegated to `IPasswordHasher`. Themes are restricted to `ValidThemes`. Profile strings are trimmed before persistence. `UpdateFavoritesAsync` replaces the starred-view list after the checks described in [`FavoriteView`](../../../NocIfc.Domain/Identity/FavoriteView.md) (at most `MaxFavorites` = 50, in-app paths only, no duplicate links); a rejected list or inactive user raises `ArgumentException` and nothing is saved. `GetCurrentUserAsync` reloads the account and reapplies administrator grants. Existing bcrypt formats remain verifiable through `IPasswordVerifier`.

`FailedLoginAlertText.Format` produces a plain-text alert with sanitized/JSON-escaped usernames and never includes passwords.
