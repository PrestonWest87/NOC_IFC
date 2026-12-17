# `FiberGatewayClient.cs`

**Source:** [`src/NocIfc.Infrastructure/Integrations/FiberIncidents/FiberGatewayClient.cs`](../../../../../src/NocIfc.Infrastructure/Integrations/FiberIncidents/FiberGatewayClient.cs)

The API's implementation of `IFiberNetworkProvider`, `ISqlServerReadOnlyMetadataClient`, and `ISqlServerFiberTopologyDiagnosticClient`. It reads the saved fiber settings (and the SQL password, when configured) from `IFiberNetworkDatabaseSettingsStore` and posts them with each request to the [fiber gateway](../../../NocIfc.FiberGateway/FiberGatewayApp.md); the API process never opens a SQL Server connection.

`FiberGatewayOptions` comes from `FIBER_GATEWAY_URL` and `FIBER_GATEWAY_TOKEN`. The typed `HttpClient` allows 90 seconds (route tracing may widen its search several times) and buffers at most 64 MiB of response.

When the gateway cannot answer, results read as unavailable, never as a SQL Server verdict:

| Situation | Route/layer error code | Metadata status |
|---|---|---|
| URL or token not configured | `fiber_gateway_not_configured` | `GatewayUnavailable` |
| 401 (token mismatch) | `fiber_gateway_unauthorized` | `GatewayUnavailable` |
| Other non-success status, connection refused | `fiber_gateway_unavailable` | `GatewayUnavailable` |
| Timeout | `fiber_gateway_timeout` | `GatewayUnavailable` |
| Unreadable body | `fiber_gateway_invalid_response` | `GatewayUnavailable` |

Route failures are `Unavailable`, so incident creation keeps the route pending as it does for any unconfirmed source. Topology diagnostics return `Unavailable` with a message naming the code. `GetLinkStatuses` returns none.
