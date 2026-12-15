# `LoginCredential`

**Source:** [`src/NocIfc.Domain/Identity/LoginCredential.cs`](../../../../src/NocIfc.Domain/Identity/LoginCredential.cs)

## Purpose

Is the minimal credential lookup result passed from SQLite to `AuthenticationService` for password verification.

## Contract

`Id` and `Username` identify the account; `PasswordHash` is nullable for compatibility with accounts that cannot sign in; `IsActive` prevents disabled accounts from authenticating. The record is internal application data and is not an API response.
