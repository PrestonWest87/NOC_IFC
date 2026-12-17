# `FiberGatewayApp.cs` and `Program.cs`

**Source:** [`src/NocIfc.FiberGateway/FiberGatewayApp.cs`](../../../src/NocIfc.FiberGateway/FiberGatewayApp.cs), [`src/NocIfc.FiberGateway/Program.cs`](../../../src/NocIfc.FiberGateway/Program.cs)

Host for the `fiber-gateway` Compose service, the only process that connects to the ArcGIS fiber SQL Server. `Program.cs` only runs `FiberGatewayApp.Create(args)`; tests call `Create` with replacement services and a loopback port.

## Boundaries

- **Stateless.** No database, data volume, or `.env`. Each request carries the saved settings (`FiberGatewaySettings`: connection JSON, table JSON, SQL password); a per-request read-only `IFiberNetworkDatabaseSettingsStore` hands them to the unchanged [`SqlServerFiberNetworkProvider`](SqlServer/SqlServerFiberNetworkProvider.md).
- **Token.** Every `/v1/*` request must carry `X-Fiber-Gateway-Token` equal to `FIBER_GATEWAY_TOKEN` (SHA-256 then fixed-time comparison). Missing token configuration returns 503; a wrong token returns 401. `GET /health` is open.
- **Network.** Compose runs it with `network_mode: service:api` and `ASPNETCORE_URLS=http://127.0.0.1:8103`, so it publishes no host port and only the API container can reach it. Request bodies are capped at 1 MiB.
- **Watchdog.** Every 5 s it checks for a non-loopback interface that is up. If the API container restarts, the gateway is left in the old namespace with none, so it exits and its restart policy starts it inside the API's new namespace. Kernel tunnel devices (`gre0`, `sit0`, ...) exist in every namespace but stay down, hence the "up" requirement.

## Endpoints

All are `POST` with the [`FiberGatewayContracts`](../NocIfc.Application/Abstractions/FiberIncidents/FiberGatewayContracts.md) bodies and return the port result records as JSON.

| Path | Calls |
|---|---|
| `/v1/route-trace` | `IFiberNetworkProvider.TraceRouteAsync` |
| `/v1/network-layer` | `IFiberNetworkProvider.GetLayerAsync` |
| `/v1/test-connection` | `ISqlServerReadOnlyMetadataClient.TestConnectionAsync` |
| `/v1/discover-columns` | `ISqlServerReadOnlyMetadataClient.DiscoverColumnsAsync` |
| `/v1/topology-diagnostics` | `ISqlServerFiberTopologyDiagnosticClient.DiagnoseAsync` |

**Tests:** `qa/NocIfc.Application.Tests/FiberGatewayTests.cs` (real host, fake SQL implementations) and `SqlServerFiberNetworkLiveTests.TracesThroughTheGatewayService` (opt-in, local SQL fixture).
