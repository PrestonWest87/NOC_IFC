# `NocIfc.Api/Controllers/ThreatController.cs`

**Source:** [`src/NocIfc.Api/Controllers/ThreatController.cs`](../../../../src/NocIfc.Api/Controllers/ThreatController.cs)

## Route and authorization

Base route `/api/v1/threat`; class requires the Threat Telemetry page. Each read/sync operation has a feature tab grant; manual synchronization also requires `Action: Manually Sync Data`. The Elastic sync/triage routes use the Reporting -> Elastic SIEM Report tab rather than Threat Telemetry.

## Endpoints

- `GET cloud-outages`, `GET microsoft-365-status`, `GET crime-incidents`: bounded threat-status queries and response DTOs.
- `GET cloud-provider-config`: `{sap_configured}` from `OperationalIntegrationSettingsCommands`, without the feed URL.
- `GET articles`, `GET articles/{articleId}`: paged RSS triage and article detail with keyword/IOC context. Legacy not-found behavior is HTTP 200 `{error:"Article not found"}`.
- `GET cves`: limit 1–200 and days_back 1–365 are checked at the boundary.
- `POST sync-cisa-kev`, `sync-cloud-status`, `fetch-crime-data`, `fetch-feeds`: invoke provider commands and return legacy `{status,message}` bodies. Cancellation propagates; operational exceptions are logged and represented by status `error` in HTTP 200 for compatibility.
- `POST sync-elastic-cache`: returns 502 on provider error, 503 when skipped, and 422 for invalid lookback.
- `POST generate-siem-triage`: requires 1–50 bounded SIEM events, limits payload size, calls the LLM command, and maps oversized input to 413 and invalid input to 422.

The controller maps domain entries to response DTOs; it does not fetch providers or execute SQL. See [Threat API](../../../API.md), [`ThreatStatusQueries`](../../NocIfc.Application/Features/Threat/ThreatStatusQueries.md), and [`CisaKevSyncCommands`](../../NocIfc.Application/Features/Threat/CisaKevSyncCommands.md).
