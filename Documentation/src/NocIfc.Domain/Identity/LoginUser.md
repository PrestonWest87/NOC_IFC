# `LoginUser`

**Source:** [`src/NocIfc.Domain/Identity/LoginUser.cs`](../../../../src/NocIfc.Domain/Identity/LoginUser.cs)

## Purpose

Carries the sanitized user profile returned after login, registration, or profile refresh. It includes account/recovery state and resolved permissions, but not the password hash or session token.

## Contract

The record holds the user ID/name, assigned role names, profile fields, account type, email and verification time, active/creation/last-login/last-activity values, recovery-email status/pending email, and allowed page/action/site-type lists. Nullable profile and timestamp fields reflect the SQLite schema; the caller applies administrator grant overrides before returning a login response.
