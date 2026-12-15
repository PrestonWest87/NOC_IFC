# `IApplicationSettingsStore`

**Source:** [`src/NocIfc.Application/Abstractions/Settings/IApplicationSettingsStore.cs`](../../../../../src/NocIfc.Application/Abstractions/Settings/IApplicationSettingsStore.cs)

## Purpose

Persistence port for global application defaults and failed-login alert configuration.

## Contract

`GetAsync` returns the current persisted settings or `null` if absent. `ActiveEmailProfileIsReadyAsync` verifies that the selected sender is configured without returning secrets. `SaveAsync` applies nullable update fields; URL/recipient/range validation belongs to `ApplicationSettingsCommands`.
