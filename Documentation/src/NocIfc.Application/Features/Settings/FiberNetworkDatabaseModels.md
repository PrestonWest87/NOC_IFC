# `FiberNetworkDatabaseModels`

**Source:** [`src/NocIfc.Application/Features/Settings/FiberNetworkDatabaseModels.cs`](../../../../../src/NocIfc.Application/Features/Settings/FiberNetworkDatabaseModels.cs)

Defines application records for fiber SQL Server settings. `FiberNetworkDatabaseConnectionUpdate` carries the connection fields, an optional password, and an explicit clear-password flag. `FiberNetworkTableDefinition` stores a selected point or cable table and its mapped schema JSON. `FiberNetworkDatabaseSettingsView` returns the optional connection, table definitions, and a boolean indicating whether a password is configured; it does not return the password.

Settings validation and persistence are handled by [`FiberNetworkDatabaseSettingsCommands`](FiberNetworkDatabaseSettingsCommands.md) and its stores. Fiber SQL access is delegated to the [Fiber Gateway](../../../NocIfc.FiberGateway/FiberGatewayApp.md).
