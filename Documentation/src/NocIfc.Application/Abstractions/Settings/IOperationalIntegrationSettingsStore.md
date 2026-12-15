# `IOperationalIntegrationSettingsStore`

**Source:** [`src/NocIfc.Application/Abstractions/Settings/IOperationalIntegrationSettingsStore.cs`](../../../../../src/NocIfc.Application/Abstractions/Settings/IOperationalIntegrationSettingsStore.cs)

## Purpose

Resolves notification destinations and Elastic connection settings from database overrides plus configured environment fallbacks.

## Contract

`GetAsync` returns effective operational destinations; `GetElasticClientSettingsAsync` returns the connection-specific subset used to recreate the Elastic client when settings change. `SaveAsync` records validated changes with actor attribution.
