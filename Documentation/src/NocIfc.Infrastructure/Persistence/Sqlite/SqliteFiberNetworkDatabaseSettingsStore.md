# `SqliteFiberNetworkDatabaseSettingsStore`

**Source:** [`src/NocIfc.Infrastructure/Persistence/Sqlite/SqliteFiberNetworkDatabaseSettingsStore.cs`](../../../../../src/NocIfc.Infrastructure/Persistence/Sqlite/SqliteFiberNetworkDatabaseSettingsStore.cs)

Stores SQL Server connection JSON, the write-only password, and selected table mappings in separate nullable `system_config` columns. Password omission retains the saved secret; clearing is explicit. Settings changes and audit events are committed together, with changed-field names but no connection password or table values in audit details. This store writes only to the application's local SQLite database, never to the configured SQL Server source.
