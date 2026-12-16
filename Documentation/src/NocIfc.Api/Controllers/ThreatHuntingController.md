# `NocIfc.Api/Controllers/ThreatHuntingController.cs`

**Source:** [`src/NocIfc.Api/Controllers/ThreatHuntingController.cs`](../../../../src/NocIfc.Api/Controllers/ThreatHuntingController.cs)

## Route and grants

Base route `/api/v1/hunting`; class requires `page.threat-hunting`. IOC matrix and OSINT pivot use `tab.threat-hunting.ioc`; article search uses `tab.threat-hunting.hunt`; Elastic reads/status/sync/triage use `tab.threat-hunting.siem`.

## Actions

- `GET iocs` takes bounded `days_back`/limit and maps IOC rows with article context.
- `GET osint-pivot` returns a validated external pivot URL for IOC type/value.
- `GET search-articles` performs bounded quoted-term search and maps article cards; invalid/empty query returns 422.
- `GET elastic-events` returns a paged local cache with hours/page/page-size constraints.
- `GET elastic-status` returns `{configured}`: whether an Elasticsearch address is set, so the page can show a "not set up" state before calling the cache.
- `POST sync-elastic-cache` additionally requires `data.sync`; provider error/skipped states map to 502/503, bad bounds to 422.
- `POST generate-siem-triage` additionally requires `ai.functions.trigger`; it accepts 1–50 events with byte bounds and maps overlarge input to 413.

Application commands own Elastic client selection, payload and site-independent query rules, and LLM prompting. The Threat controller retains legacy `/threat/*` aliases for Elastic sync and triage. See [Hunting API](../../../API.md) and [`ThreatHuntingQueries`](../../NocIfc.Application/Features/Threat/ThreatHuntingQueries.md).
