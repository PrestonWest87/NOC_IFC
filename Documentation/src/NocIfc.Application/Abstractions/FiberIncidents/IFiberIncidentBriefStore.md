# `IFiberIncidentBriefStore.cs`

**Source:** [`src/NocIfc.Application/Abstractions/FiberIncidents/IFiberIncidentBriefStore.cs`](../../../../../src/NocIfc.Application/Abstractions/FiberIncidents/IFiberIncidentBriefStore.cs)

Narrow port for one incident's saved AI brief: read (null when the incident does not exist) and replace. Kept apart from `IFiberIncidentStore` so brief persistence does not widen the main incident store. Implemented by [`SqliteFiberIncidentBriefStore`](../../../NocIfc.Infrastructure/Persistence/Sqlite/SqliteFiberIncidentBriefStore.md).
