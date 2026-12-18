# `ISqlServerReadOnlyMetadataClient`

**Source:** [`src/NocIfc.Application/Abstractions/Settings/ISqlServerReadOnlyMetadataClient.cs`](../../../../../src/NocIfc.Application/Abstractions/Settings/ISqlServerReadOnlyMetadataClient.cs)

The SQL Server setup port exposes only connection testing and column discovery. Implementations have no generic SQL execution method: connection testing uses `SELECT 1`, while column discovery reads `INFORMATION_SCHEMA.COLUMNS` using schema/table parameters. Results contain only column metadata and sanitized operation status.

`GatewayUnavailable` (API `GATEWAY_UNAVAILABLE`) is returned by the API's `FiberGatewayClient` when the fiber gateway did not answer or rejected the token, so it is never confused with a SQL Server result.
