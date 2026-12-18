# `SqlServerConnectionInfo`

**Source:** [`src/NocIfc.Application/Abstractions/Settings/SqlServerConnectionInfo.cs`](../../../../../src/NocIfc.Application/Abstractions/Settings/SqlServerConnectionInfo.cs)

Non-secret connection target for the external SQL Server: certificate/server name, explicit IP, optional named instance/TCP port, optional database/catalog, and SQL username. The password is deliberately stored and passed through a separate write-only path.
