# `IInfrastructureStabilityStore`

**Source:** [`src/NocIfc.Application/Abstractions/Reporting/IInfrastructureStabilityStore.cs`](../../../../../src/NocIfc.Application/Abstractions/Reporting/IInfrastructureStabilityStore.cs)

Port for imported infrastructure stability samples. `UpsertAsync` writes a batch in one transaction, replacing an existing sample for the same metric and hour; `GetSinceAsync` returns samples at or after a UTC instant, oldest first. Implemented by [`SqliteInfrastructureStabilityStore`](../../../NocIfc.Infrastructure/Persistence/Sqlite/SqliteInfrastructureStabilityStore.md).
