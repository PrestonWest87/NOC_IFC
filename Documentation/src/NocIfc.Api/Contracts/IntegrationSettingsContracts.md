# `NocIfc.Api/Contracts/IntegrationSettingsContracts.cs`

**Source:** [`src/NocIfc.Api/Contracts/IntegrationSettingsContracts.cs`](../../../../src/NocIfc.Api/Contracts/IntegrationSettingsContracts.cs)

## Write-only integration settings contract

`IntegrationSettingsUpdateRequest` uses `JsonExtensionData` to preserve partial update semantics. Only notification destinations, Elastic endpoint/key/TLS/CA/timeout/max-result, crime alert fields, and `sap_status_feed_url` are accepted. Each JSON value is converted by expected type; null means clear the DB override/use environment fallback. `ProvidedFields` carries exact property presence to application/storage code so omitted values remain unchanged.

`IntegrationSettingsResponse` returns resolved values, per-field `sources` map, and `elastic_api_key_configured` boolean only; the secret itself is never serialized. Range/address/email checks and audit field lists are in `OperationalIntegrationSettingsCommands`. Unknown properties and wrong JSON types fail before persistence. See [`ApplicationSettingsController`](../Controllers/ApplicationSettingsController.md).

The fiber network database (ArcGIS integration) contracts keep connection credentials write-only. The response includes the SQL Server target and username but never the password; `PasswordConfigured` is a boolean. Connection updates may omit a password to retain the saved value or set `clearPassword` to clear it. Table updates contain manually entered schema/table names, a point/cable type, `sourceWkid`, role-to-column mappings, and optional selected columns. Column discovery accepts only `{schemaName,tableName}` and returns metadata from a parameterized read of `INFORMATION_SCHEMA.COLUMNS`; it never returns row values. Legacy GIS DTOs and columns remain in the codebase for compatibility, but their HTTP routes have been removed.
