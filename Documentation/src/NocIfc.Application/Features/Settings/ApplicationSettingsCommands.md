# `ApplicationSettingsCommands`

**Source:** [`src/NocIfc.Application/Features/Settings/ApplicationSettingsCommands.cs`](../../../../../src/NocIfc.Application/Features/Settings/ApplicationSettingsCommands.cs)

## Purpose

Reads and validates global defaults: public application URL, technology stack, monitored ASNs, and failed-login alert settings.

## Behavior

- `GetAsync` hides failed-login alert recipients unless the caller is an administrator or has `Action: Manage Application Settings`.
- `SaveAsync` requires at least one field, applies per-field length and numeric bounds, normalizes HTTP(S) URL shape and recipients, and validates that enabled failed-login alerts have recipients plus a ready sender profile.
- Persistence is delegated to `IApplicationSettingsStore`; the controller enforces page/tab/action access.

## Notable contract

`public_app_url` validation is syntactic (absolute HTTP(S), no query or fragment); approved-host policy is a separate deployment/authorization decision.
