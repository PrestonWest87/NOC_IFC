# `AuthenticatedUser`

**Source:** [`src/NocIfc.Domain/Identity/AuthenticatedUser.cs`](../../../../src/NocIfc.Domain/Identity/AuthenticatedUser.cs)

## Purpose

Represents the identity and authorization grants resolved for one authenticated request or WebSocket connection. The API middleware and permission filters consume this type; it contains no token or database behavior.

## Contract

| Member | Meaning |
|---|---|
| `Id`, `Username`, `Role` | Database user identity and current role name. |
| `AllowedPages` | Page grants usable by application/API authorization. |
| `AllowedActions` | Action and tab grants. |
| `AllowedSiteTypes` | Site categories visible to this user. |
| `AccountType` | `individual` or `display`; used to keep display accounts out of individual-only recovery views. |
| `IsAdministrator` | True only for role names `admin` or `administrator`, case-insensitively. |
