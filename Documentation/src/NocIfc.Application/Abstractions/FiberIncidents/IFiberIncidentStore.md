# `IFiberIncidentStore.cs`

**Source:** [`src/NocIfc.Application/Abstractions/FiberIncidents/IFiberIncidentStore.cs`](../../../../../src/NocIfc.Application/Abstractions/FiberIncidents/IFiberIncidentStore.cs)

Application-owned persistence port for compact active-board reads, company/type configuration, counted incident-group assignment/edit/milestones, incident detail/create, appending circuit snapshots, connected-route additions, range restoration, notes, company-scoped communication drafts/deliveries, close/history, and artifact retry. Mutating methods take the authenticated actor and use one SQLite transaction for state, incident timeline, and non-sensitive global audit changes.

The explicit implementation is the partial [`SqliteFiberIncidentStore`](../../../NocIfc.Infrastructure/Persistence/Sqlite/SqliteFiberIncidentStore.md). The port exposes incident/domain records rather than EF entities.
