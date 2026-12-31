# `NocIfc.Infrastructure/Integrations/Weather/RegionalHazardSyncClient.cs`

**Source:** [`src/NocIfc.Infrastructure/Integrations/Weather/RegionalHazardSyncClient.cs`](../../../../../src/NocIfc.Infrastructure/Integrations/Weather/RegionalHazardSyncClient.cs)

## Role and coverage

Implements `IRegionalHazardSyncProvider` for the one-minute NWS active-alert poll, slower SPC/USGS feeds, hazard reconciliation, and proximity notifications. It delegates row/cache operations to `SqliteRegionalHazardSyncStore`, geometry scope to [`ArkansasFireCoverage`](ArkansasFireCoverage.md), forecast-independent wildfire data to [`WfcaWildfireClient`](WfcaWildfireClient.md), and email to the active `IEmailSender`.

## NWS active-alert poll

`SyncNwsAlertsAsync` first obtains a database-backed poll reservation. It reports `throttled` when another poll was made within the central 60-second lease and `backoff` when the last provider response supplied a future `Retry-After`; it does not issue another HTTP request in those states. A reserved request queries one combined `area=AR,LA,TX,MS,MO,OK,TN` URL, sends the NWS User-Agent, and reuses ETag/Last-Modified validators. Response bytes are bounded at 32 MiB.

A 304 updates successful freshness while retaining the last response; a 304 without cached content is recorded as failure and validators are cleared. Non-200 results record HTTP status, duration, and optional Retry-After. A valid FeatureCollection is split into Arkansas and 50-mile-border snapshots and persisted with provider freshness, feature counts, CAP lifecycle rows, and validators.

`SplitAlerts` omits expired alerts and cancel messages from active snapshots. It records references to superseded/cancelled CAP identifiers, normalizes alert geometry with `noc_coverage_scope` and precision metadata, and creates stable hazard rows for non-cancel messages.

For coverage, the client prefers polygon/line geometry. If that geometry is missing or invalid, it maps county SAME/UGC codes through the bundled counties. A neighboring-state county counts only when its shape falls within the 50-mile buffer. The bundled file contains every county in those states, and results are cached by county.

The client drops an alert that names counties when none are in Arkansas or the border strip. It uses state fallback only when an alert has no county codes. Valid geometry outside the coverage area is not included just because a broader state label covers it.

Expiration comes from the feed's `expires` field. Active/display consumers must enforce it as time advances.

## Regional feeds

`SyncRegionalFeedsAsync` concurrently refreshes 17 SPC products (categorical Days 1–3; separate tornado, hail, wind, and significant-event layers for Days 1–2; combined severe and significant-probability layers for Day 3), Arkansas USGS earthquakes, and the outward 50-mile corridor query. SPC feed concurrency is limited to four requests. Earthquakes are limited to the previous seven days and magnitude >=2.0 at the source, then filtered with the exact county geometry. The six bordering states are included in coverage metadata; the out-of-state query uses the county-buffer bounds and later point-in-buffer filtering. Each GeoJSON response must be a FeatureCollection and is capped at 32 MiB. Successful snapshots replace cached data; failures record freshness/error while preserving the previous last-good payload.

After regional polling, new earthquakes at least magnitude 2.5 and within 50 miles of a geocoded site are grouped into one email. The dedupe IDs are stored only after successful delivery, so failed email remains eligible next run. Wildfire proximity checks use the configured NOC notification recipient, site coordinates, perimeter geometry when available, and a 5-mile threshold; fires <=1 acre are considered only within 1 mile. Repeat wildfire alerts require a newly eligible incident or at least 0.5 miles of inward movement. Alert/proximity state is persisted only after successful send (or when there are no new matches).

The method invalidates the five-minute WFCA cache after the regional sync and returns per-feed status plus an aggregate `ok`/`partial_failure` result. Provider errors are isolated per feed; cancellation propagates.

## Helpers and operational boundary

The remaining helpers parse GeoJSON/USGS coordinates, CAP references/geocodes, numeric/time values, retry headers, and safe bounded provider responses. Date labels in notification bodies are rendered in `America/Chicago` with `CST`/`CDT`. Alert messages use settings from `IFacilityDirectoryStore` and `IOperationalIntegrationSettingsStore`; the administrator email is added to the NWS User-Agent only when present and not already included.

See [regional hazard data flow](../../../../architecture/DATA_FLOWS.md), [scheduler policy](../../../../reference/SCHEDULER.md), and [`RegionalHazardSyncCommands`](../../../NocIfc.Application/Features/Regional/RegionalHazardSyncCommands.md).
