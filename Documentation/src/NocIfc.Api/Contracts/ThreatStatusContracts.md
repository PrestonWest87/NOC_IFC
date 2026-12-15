# `NocIfc.Api/Contracts/ThreatStatusContracts.cs`

**Source:** [`src/NocIfc.Api/Contracts/ThreatStatusContracts.cs`](../../../../src/NocIfc.Api/Contracts/ThreatStatusContracts.cs)

## DTOs in this file

- `CloudOutageResponse` projects provider/service/title/description/link, resolution state, update time, external incident ID, provider status code, `is_maintenance`, `window_start`/`window_end`, and `maintenance_status` (`planned`, `in_progress`, `completed`, or `null` for incidents), computed at response time by [`CloudMaintenanceNotice.Status`](../../NocIfc.Application/Features/Threat/CloudMaintenanceNotice.md).
- `CrimeIncidentResponse` maps the persisted incident ID/category/title/time/distance/severity/coordinates; time is serialized as UTC with microseconds and a `Z` suffix.
- `Microsoft365IncidentResponse` adds a user-facing `status_label` beside raw status code.
- `Microsoft365ServiceStatusResponse` groups active incidents under a stable service ID/name/status.
- `Microsoft365StatusResponse` wraps source/feed URLs, freshness/status/error/duration, stale threshold, service map, and current incidents.

`ThreatStatusQueries` derives labels, feed freshness, limits, and service grouping before these DTO mappers run. Keep source URLs/status code casing stable for the Cloud Services UI.
