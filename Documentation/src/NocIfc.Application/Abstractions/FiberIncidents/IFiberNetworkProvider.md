# `IFiberNetworkProvider.cs`

**Source:** [`src/NocIfc.Application/Abstractions/FiberIncidents/IFiberNetworkProvider.cs`](../../../../../src/NocIfc.Application/Abstractions/FiberIncidents/IFiberNetworkProvider.cs)

Read-only network-source port for endpoint trace, viewport layer, and transient source status. Application creation accepts an unverified/unavailable trace as pending and rejects only source-confirmed invalid, disconnected, or ambiguous topology. The SQL Server adapter traces the shortest path between the endpoints, weighted by cable geometry length in the source SRID, and reports `fiber_route_multiple_paths` only when the best path that avoids any one of its cables is within 10% of that length.

The API registers [`FiberGatewayClient`](../../../NocIfc.Infrastructure/Integrations/FiberIncidents/FiberGatewayClient.md), which forwards to [`SqlServerFiberNetworkProvider`](../../../NocIfc.FiberGateway/SqlServer/SqlServerFiberNetworkProvider.md) in the fiber gateway.
