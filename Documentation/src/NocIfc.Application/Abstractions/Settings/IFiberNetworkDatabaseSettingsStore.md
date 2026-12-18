# `IFiberNetworkDatabaseSettingsStore`

**Source:** [`src/NocIfc.Application/Abstractions/Settings/IFiberNetworkDatabaseSettingsStore.cs`](../../../../../src/NocIfc.Application/Abstractions/Settings/IFiberNetworkDatabaseSettingsStore.cs)

Persists the SQL Server connection configuration, write-only password, and point/cable table mappings in the application's `system_config` row. Ordinary reads return only `PasswordConfigured`; the password is available only through `GetPasswordForProviderAsync`. Connection/table changes update `updated_at_utc` and `updated_by` and audit changed field names, never values.
