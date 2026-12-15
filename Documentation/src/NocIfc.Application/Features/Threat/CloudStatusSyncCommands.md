# `CloudStatusSyncCommands`

**Source:** [`src/NocIfc.Application/Features/Threat/CloudStatusSyncCommands.cs`](../../../../../src/NocIfc.Application/Features/Threat/CloudStatusSyncCommands.cs)

## Purpose

Application use case for scheduled/manual cloud-status synchronization.

## Contract

`ExecuteAsync` delegates to `ICloudStatusSyncProvider`; the result reports additions, resolutions, filters, and failed providers. Polling, reconciliation, and Microsoft 365 freshness tracking live in the infrastructure/provider store.
