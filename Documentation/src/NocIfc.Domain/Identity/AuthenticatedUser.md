# `AuthenticatedUser`

**Source:** [`src/NocIfc.Domain/Identity/AuthenticatedUser.cs`](../../../../src/NocIfc.Domain/Identity/AuthenticatedUser.cs)

## Purpose

Represents the identity and effective access resolved for one authenticated request or WebSocket connection. The API middleware, permission filters, WebSocket hub, and application commands consume this type; it contains no token or database behavior.

## Contract

| Member | Meaning |
|---|---|
| `Id`, `Username` | Database user identity. |
| `Roles` | Names of every role assigned to the user (sorted); used for display and Shift Logbook partitioning, never for authorization. |
| `Access` | The user's [`EffectiveAccess`](EffectiveAccess.md): union of permission IDs and site types across their roles. All authorization decisions use it. |
| `AccountType` | `individual` or `display`; keeps display accounts out of individual-only recovery views. |
| `IsAdministrator` | True when `Access` holds `system.admin`. |
