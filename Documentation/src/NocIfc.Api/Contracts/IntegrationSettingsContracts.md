# `NocIfc.Api/Contracts/IntegrationSettingsContracts.cs`

**Source:** [`src/NocIfc.Api/Contracts/IntegrationSettingsContracts.cs`](../../../../src/NocIfc.Api/Contracts/IntegrationSettingsContracts.cs)

## Write-only integration settings contract

`IntegrationSettingsUpdateRequest` uses `JsonExtensionData` to preserve partial update semantics. Only notification destinations, Elastic endpoint/key/TLS/CA/timeout/max-result, crime alert fields, and `sap_status_feed_url` are accepted. Each JSON value is converted by expected type; null means clear the DB override/use environment fallback. `ProvidedFields` carries exact property presence to application/storage code so omitted values remain unchanged.

`IntegrationSettingsResponse` returns resolved values, per-field `sources` map, and `elastic_api_key_configured` boolean only; the secret itself is never serialized. Range/address/email checks and audit field lists are in `OperationalIntegrationSettingsCommands`. Unknown properties and wrong JSON types fail before persistence. See [`ApplicationSettingsController`](../Controllers/ApplicationSettingsController.md).

`GisLinksUpdateRequest` has up to two exact allowlisted feature layer URLs, independent `schemaJson` role mappings, and optional shared `sharedCredentialJson`. Omitting the credential retains the stored value; explicit JSON `null` clears it. Reads return sanitized status and `sharedCredentialConfigured`, never credential contents. `isEnabled` is derived; there is no toggle. The settings route never contacts GIS.
