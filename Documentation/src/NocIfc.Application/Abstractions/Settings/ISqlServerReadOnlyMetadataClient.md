# `ISqlServerReadOnlyMetadataClient`

**Source:** [`src/NocIfc.Application/Abstractions/Settings/ISqlServerReadOnlyMetadataClient.cs`](../../../../../src/NocIfc.Application/Abstractions/Settings/ISqlServerReadOnlyMetadataClient.cs)

The SQL Server setup port exposes only connection testing and column discovery. Implementations have no generic SQL execution method: connection testing uses `SELECT 1`, while column discovery reads `INFORMATION_SCHEMA.COLUMNS` using schema/table parameters. Results contain only column metadata and sanitized operation status.
