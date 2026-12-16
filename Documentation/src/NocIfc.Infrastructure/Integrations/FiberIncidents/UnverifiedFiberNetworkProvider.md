# `UnverifiedFiberNetworkProvider.cs`

**Source:** [`src/NocIfc.Infrastructure/Integrations/FiberIncidents/UnverifiedFiberNetworkProvider.cs`](../../../../../src/NocIfc.Infrastructure/Integrations/FiberIncidents/UnverifiedFiberNetworkProvider.cs)

Fail-closed `IFiberNetworkProvider` registered while the SQL Server source schema's geometry and topology mappings are unconfirmed. Both route and viewport calls return `Unavailable` and perform no database request. Replace it with a bounded SQL `SELECT` provider only after the configured table/column mappings are verified; never add a write operation to the external database client.
