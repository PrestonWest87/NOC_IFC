# `SqlServerReadOnlyMetadataClient`

**Source:** [`src/NocIfc.Infrastructure/Integrations/FiberIncidents/SqlServerReadOnlyMetadataClient.cs`](../../../../../src/NocIfc.Infrastructure/Integrations/FiberIncidents/SqlServerReadOnlyMetadataClient.cs)

Uses `Microsoft.Data.SqlClient` with encrypted, certificate-validated SQL Authentication and `ApplicationIntent=ReadOnly`. Named instances use SQL Browser unless a TCP port is explicitly supplied. The client exposes only `SELECT 1` connection testing and a parameterized `SELECT TOP (501)` from `INFORMATION_SCHEMA.COLUMNS`; it does not accept SQL text, read table rows, or perform DML/DDL. SQL Server authentication and connection errors are mapped to sanitized statuses, never raw exception text.
