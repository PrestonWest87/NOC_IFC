# `ISqlServerFiberTopologyDiagnosticClient`

**Source:** [`src/NocIfc.Application/Abstractions/Settings/ISqlServerFiberTopologyDiagnosticClient.cs`](../../../../../src/NocIfc.Application/Abstractions/Settings/ISqlServerFiberTopologyDiagnosticClient.cs)

Application port for a bounded, read-only check of whether mapped cable Shape endpoints match mapped splice points in the configured fiber SQL Server source. The API implementation delegates this call through the [Fiber Gateway](../../../NocIfc.FiberGateway/SqlServer/SqlServerFiberTopologyDiagnosticClient.md); only that gateway connects to the source database.

The result reports `Available`, `CredentialsNotConfigured`, `InvalidConfiguration`, `AuthenticationFailed`, or `Unavailable`, plus checked cable rows, matched and unmatched start/end counts, ambiguous endpoint count, truncation state, up to 50 examples, and safe provider diagnostics. `SqlServerTopologyEndpointMatch` includes cable and point identifiers/names and the endpoint kind. It is an operator diagnostic, not a topology repair or proof that every source row is valid.
