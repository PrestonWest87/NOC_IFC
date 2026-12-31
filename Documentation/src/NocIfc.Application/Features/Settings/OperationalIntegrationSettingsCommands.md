# `OperationalIntegrationSettingsCommands`

**Source:** [`src/NocIfc.Application/Features/Settings/OperationalIntegrationSettingsCommands.cs`](../../../../../src/NocIfc.Application/Features/Settings/OperationalIntegrationSettingsCommands.cs)

## Purpose

Resolves and validates notification destinations, crime alert contacts, the SAP status-feed URL, and separately stored GIS link/mapping/credential settings.

## Behavior

`GetAsync` returns effective database overrides, environment fallbacks, and source metadata.

`SaveAsync` accepts only recognized fields and normalizes recipient lists to their configured limits. It accepts `sap_status_feed_url` only when it is an absolute HTTP(S) URL of at most 2,048 characters, with a host and no credentials or fragment. A query string is allowed because tenant feed URLs may carry an access token there. The store records the acting user.

`GisLinkSettingsCommands` remains for legacy settings compatibility but is no longer used by the current Fiber Network Database UI or runtime source. SQL Server connection and table mappings are owned by `FiberNetworkDatabaseSettingsCommands` and the separate `IFiberNetworkDatabaseSettingsStore`.
