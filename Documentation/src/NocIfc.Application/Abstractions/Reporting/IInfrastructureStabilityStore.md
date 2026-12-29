# `IInfrastructureStabilityStore`

**Source:** [`src/NocIfc.Application/Abstractions/Reporting/IInfrastructureStabilityStore.cs`](../../../../../src/NocIfc.Application/Abstractions/Reporting/IInfrastructureStabilityStore.cs)

Port for imported infrastructure stability samples. `UpsertAsync` writes a batch of per-device samples in one transaction, replacing an existing sample for the same device and hour, removing older metric-level rows for those hours, and deleting samples before a cutoff and devices without samples. `GetHourlyAveragesSinceAsync` returns one sample per metric and hour (averaged over devices, empty `Node`), oldest first. `GetDevicesAsync` returns one metric's devices over a window as `InfrastructureStabilityDeviceSummary`, lowest availability first. Implemented by [`SqliteInfrastructureStabilityStore`](../../../NocIfc.Infrastructure/Persistence/Sqlite/SqliteInfrastructureStabilityStore.md).
