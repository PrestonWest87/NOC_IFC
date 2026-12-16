# `OperationalIntegrationSettingsCommands`

**Source:** [`src/NocIfc.Application/Features/Settings/OperationalIntegrationSettingsCommands.cs`](../../../../../src/NocIfc.Application/Features/Settings/OperationalIntegrationSettingsCommands.cs)

## Purpose

Resolves and validates notification destinations, Elastic endpoint/security settings, crime alert contacts, the SAP status feed URL, and separately stored GIS link/mapping/credential settings.

## Behavior

`GetAsync` returns effective database overrides/environment fallbacks and source metadata, exposing only whether the Elastic key is configured. `SaveAsync` accepts only recognized provided fields, normalizes bounded recipient lists and HTTP(S) Elastic URLs without credentials/query/fragment, validates timeout/result limits, accepts `sap_status_feed_url` (≤ 2048 characters) as an absolute HTTP(S) URL with a host and no credentials or fragment—a query string is allowed because tenant feed URLs can carry their access token there—and records the actor through the store. The Elastic key is write-only and is used by `GetElasticClientSettingsAsync` for runtime client construction.

`GisLinkSettingsCommands` accepts only the two exact v1 GIS HTTPS layer URLs and independent JSON role-to-field mappings. It derives link enablement from valid configuration, reads sanitized process-local status, and returns only a credential-configured flag. Credential omission retains the saved payload; explicit null clears it. Validation/save never probes either endpoint. The token exchange remains fail-closed pending GIS-owner confirmation.
