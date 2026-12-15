# `IRegionalHazardSyncProvider`

**Source:** [`src/NocIfc.Application/Abstractions/Regional/IRegionalHazardSyncProvider.cs`](../../../../../src/NocIfc.Application/Abstractions/Regional/IRegionalHazardSyncProvider.cs)

## Purpose

Provider boundary separating frequent NWS alert polling from slower regional hazard feeds.

## Contract

`SyncNwsAlertsAsync` refreshes the combined Arkansas/border-corridor alert source. `SyncRegionalFeedsAsync` refreshes the other regional feeds. Both return JSON status summaries; persistence, lease/reconciliation behavior, and result presentation belong to application/infrastructure implementations.
