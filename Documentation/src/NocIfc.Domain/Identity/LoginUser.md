# `LoginUser`

**Source:** [`src/NocIfc.Domain/Identity/LoginUser.cs`](../../../../src/NocIfc.Domain/Identity/LoginUser.cs)

## Purpose

Carries the sanitized user profile returned after login, registration, or profile refresh. It includes account/recovery state and resolved permissions, but not the password hash or session token.

## Contract

The record includes:

- user ID and name, assigned role names, and profile fields;
- theme and `Clock24h` (status-bar clock format);
- account type, email and verification time, active state, creation time, last login, and last activity;
- recovery-email status and pending email;
- effective permission IDs and site types;
- `Favorites` (starred views; see [`FavoriteView`](FavoriteView.md)).

Nullable profile and timestamp fields reflect the SQLite schema. Before returning a login response, the caller applies administrator permission expansion and role-shadow access.
