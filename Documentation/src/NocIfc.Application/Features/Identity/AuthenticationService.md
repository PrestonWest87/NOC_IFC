# `AuthenticationService`

**Source:** [`src/NocIfc.Application/Features/Identity/AuthenticationService.cs`](../../../../../src/NocIfc.Application/Features/Identity/AuthenticationService.cs)

## Purpose

Coordinates credential verification, session issuance/revocation, profile/theme updates, invitation validation, and registration.

## Authentication and registration flow

`AuthenticateAsync` loads active credentials, verifies the stored hash, creates an opaque GUID session token, asks the store to atomically persist login/activity and session data, then applies full catalog grants to administrator roles. `CompleteRegistrationAsync` validates the invitation token hash before hashing the new password and atomically consuming the invite/creating the user/session.

## Profile invariants

Password changes require the old password and a 12-character minimum; password hashing is delegated to `IPasswordHasher`. Themes are restricted to `ValidThemes`. Profile strings are trimmed before persistence. `GetCurrentUserAsync` reloads the account and reapplies administrator grants. Existing bcrypt formats remain verifiable through `IPasswordVerifier`.

`FailedLoginAlertText.Format` produces a plain-text alert with sanitized/JSON-escaped usernames and never includes passwords.
