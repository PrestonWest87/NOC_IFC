# `NocIfc.Infrastructure/Persistence/Sqlite/SqliteOperationalIntegrationSettingsStore.cs`

**Source:** [`src/NocIfc.Infrastructure/Persistence/Sqlite/SqliteOperationalIntegrationSettingsStore.cs`](../../../../../src/NocIfc.Infrastructure/Persistence/Sqlite/SqliteOperationalIntegrationSettingsStore.cs)

## Environment fallback resolution

Implements `IOperationalIntegrationSettingsStore`. `GetAsync` reads notification destinations, Elastic options, crime alert contacts, and `sap_status_feed_url` from the first `system_config` row. A database `NULL` means “use the environment fallback”; a stored empty string is an explicit blank override. The result carries a per-field `database`/`environment` source map for the Settings UI. API output exposes only a boolean for whether the Elastic API key is configured, not the key itself.

`GetElasticClientSettingsAsync` creates the runtime adapter input from DB overrides or `IntegrationEnvironmentSettings`. Placeholder keys (`your_read_only_api_key`, `changeme`, `placeholder`, case-insensitively) are treated as absent. The `ElasticSearchClient` performs endpoint/TLS/query validation.

## Persistence and audit

`SaveAsync` initializes `system_config` if missing, then writes only fields named by `ProvidedFields`; explicit null clears an override so the environment fallback is used again. It requires at least one field. Settings update and audit are one transaction. Audit details contain sorted changed field names only, never destination or secret values.

Legacy GIS link JSON and credential JSON remain in separate `system_config` columns for compatibility; the current Application Settings UI no longer uses them. SQL Server connection/password/table mappings are stored by `SqliteFiberNetworkDatabaseSettingsStore` in their own columns. No external SQL Server request occurs in this settings store.

Email recipient validation, Elastic bounds/URL checks, secret-safe request mapping, action authorization, and “reset to environment” behavior are owned by `OperationalIntegrationSettingsCommands`/the API.
