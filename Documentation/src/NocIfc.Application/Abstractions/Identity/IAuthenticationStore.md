# `IAuthenticationStore`

**Source:** [`src/NocIfc.Application/Abstractions/Identity/IAuthenticationStore.cs`](../../../../../src/NocIfc.Application/Abstractions/Identity/IAuthenticationStore.cs)

## Purpose

Persistence boundary for login, session lifecycle, profile updates, and single-use registration.

## Contract

- Credential lookup returns the stored hash and active flag; password verification is done by `IPasswordVerifier`.
- `CreateSessionAsync` conditionally records login/activity time and inserts the supplied opaque token only if the account is still active and its hash has not changed.
- Current-user lookup, per-token revocation, theme, clock-format, and starred-view (`UpdateFavoritesAsync`) updates, and password-hash reads are isolated operations.
- `UpdateProfileAsync` uses the expected old hash when a password change is requested, preventing an overwrite after a concurrent password change.
- Invite lookup accepts a token hash and time. `CompleteRegistrationAsync` consumes the invite and creates the user/session atomically.
