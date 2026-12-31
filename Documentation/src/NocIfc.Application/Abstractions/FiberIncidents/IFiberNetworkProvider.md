# `IFiberNetworkProvider.cs`

**Source:** [`src/NocIfc.Application/Abstractions/FiberIncidents/IFiberNetworkProvider.cs`](../../../../../src/NocIfc.Application/Abstractions/FiberIncidents/IFiberNetworkProvider.cs)

This read-only port provides endpoint traces, viewport layers, and transient source status. Incident creation accepts an unverified or unavailable trace as pending. It rejects only topology that the source confirms is invalid, disconnected, or ambiguous.

The SQL Server adapter finds the shortest path between the endpoints. It weights cables by geometry length in the source SRID. It reports `fiber_route_multiple_paths` only when the best path that avoids any one cable is within 10% of the shortest-path length.

The API registers [`FiberGatewayClient`](../../../NocIfc.Infrastructure/Integrations/FiberIncidents/FiberGatewayClient.md), which forwards to [`SqlServerFiberNetworkProvider`](../../../NocIfc.FiberGateway/SqlServer/SqlServerFiberNetworkProvider.md) in the fiber gateway.
