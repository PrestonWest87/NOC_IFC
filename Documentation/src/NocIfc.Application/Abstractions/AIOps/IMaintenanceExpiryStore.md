# `IMaintenanceExpiryStore`

**Source:** [`src/NocIfc.Application/Abstractions/AIOps/IMaintenanceExpiryStore.cs`](../../../../../src/NocIfc.Application/Abstractions/AIOps/IMaintenanceExpiryStore.cs)

## Purpose

Clears monitored-site maintenance flags whose ETR has expired.

## Contract

`ClearExpiredAsync` receives the current Central date and UTC instant, returns the names of changed sites, and leaves still-active maintenance untouched. The Worker calls it through `MaintenanceExpiryCommands` on the registry schedule.
