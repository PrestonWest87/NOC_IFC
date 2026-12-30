# `IOperationalIntegrationSettingsStore`

**Source:** [`src/NocIfc.Application/Abstractions/Settings/IOperationalIntegrationSettingsStore.cs`](../../../../../src/NocIfc.Application/Abstractions/Settings/IOperationalIntegrationSettingsStore.cs)

## Purpose

Resolves notification destinations, crime alert contacts, and the SAP status-feed URL from database overrides plus configured environment fallbacks.

## Contract

`GetAsync` returns effective settings and their database/environment sources. `SaveAsync` records validated changes with actor attribution.
