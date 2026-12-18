# `FiberGatewayContracts.cs`

**Source:** [`src/NocIfc.Application/Abstractions/FiberIncidents/FiberGatewayContracts.cs`](../../../../../src/NocIfc.Application/Abstractions/FiberIncidents/FiberGatewayContracts.cs)

HTTP contract shared by the API's [`FiberGatewayClient`](../../../NocIfc.Infrastructure/Integrations/FiberIncidents/FiberGatewayClient.md) and the [fiber gateway](../../../NocIfc.FiberGateway/FiberGatewayApp.md): endpoint paths, the `X-Fiber-Gateway-Token` header, web-default JSON options, and one request record per endpoint. `FiberGatewaySettings` carries the stored connection JSON, table JSON, and SQL password because the gateway keeps no settings. Responses reuse the port records (`FiberNetworkResult<T>`, `SqlServerConnectionTestResult`, `SqlServerColumnDiscoveryResult`, `SqlServerTopologyDiagnosticResult`), so both sides serialize the same types.
