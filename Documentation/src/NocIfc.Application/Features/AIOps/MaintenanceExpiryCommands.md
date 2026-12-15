# `MaintenanceExpiryCommands`

**Source:** [`src/NocIfc.Application/Features/AIOps/MaintenanceExpiryCommands.cs`](../../../../../src/NocIfc.Application/Features/AIOps/MaintenanceExpiryCommands.cs)

## Purpose

Adapts the scheduled maintenance-expiry job to the persistence port.

## Time behavior

At execution it captures one UTC instant, converts that instant to the current `America/Chicago` date, and passes both values to `IMaintenanceExpiryStore`. The store returns the site names whose expired maintenance was cleared.
