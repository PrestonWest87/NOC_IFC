# `NocIfc.FiberGateway.Program`

**Source:** [`src/NocIfc.FiberGateway/Program.cs`](../../../src/NocIfc.FiberGateway/Program.cs)

The Fiber Gateway entry point delegates process creation and startup to [`FiberGatewayApp`](FiberGatewayApp.md). The application configures its HTTP endpoints, SQL Server clients, authentication between the API and gateway, and network-watchdog behavior.

The gateway is the only process allowed to query the ArcGIS fiber SQL Server. It exposes narrowly scoped metadata, map-layer, route, and topology-diagnostic operations; it does not expose a general SQL endpoint.
