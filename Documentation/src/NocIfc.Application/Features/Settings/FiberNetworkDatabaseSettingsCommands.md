# `FiberNetworkDatabaseSettingsCommands`

**Source:** [`src/NocIfc.Application/Features/Settings/FiberNetworkDatabaseSettingsCommands.cs`](../../../../../src/NocIfc.Application/Features/Settings/FiberNetworkDatabaseSettingsCommands.cs)

Validates and persists SQL Server target details, a write-only SQL password, and up to ten manually named point/cable tables. The server name is used for TLS certificate validation; the supplied IP and named instance or optional TCP port form the network target. The optional catalog uses the login default when blank. Table role mappings validate required feature IDs, names, point kinds, geometry representations, measured lengths, and cable from/to node IDs. Metadata test/discovery operations use only `ISqlServerReadOnlyMetadataClient` and never return source rows.
