# `NocIfc.Infrastructure/Integrations/Threat/CrimeDataSyncClient.cs`

**Source:** [`src/NocIfc.Infrastructure/Integrations/Threat/CrimeDataSyncClient.cs`](../../../../../src/NocIfc.Infrastructure/Integrations/Threat/CrimeDataSyncClient.cs)

## Responsibility

Implements `ICrimeDataSyncProvider` by fetching Little Rock CAD incidents, geocoding them through ArcGIS, persisting a bounded recent window, and sending perimeter notifications through `IEmailSender`. The alert center is the configured Little Rock headquarters coordinate (`34.6755, -92.3235`), not each monitored site.

## Sync path

`SyncAsync` posts to the CAD endpoint, converts every CAD text field to plain text with `FeedText.ToPlainText`, caps the JSON response at 16 MiB, and requires an array. It examines rows independently: malformed/non-object rows, invalid dispatch dates, and entries older than 168 hours are skipped. `dispatchDate` is parsed as local `America/Chicago` time and converted to UTC. The location is geocoded with a five-second timeout and a 1 MiB response bound. A process-local, lock-protected 500-entry LRU caches both exact and approximate results. If ArcGIS fails, an approximate point is generated near headquarters and the title is marked `(Approx Loc)`.

Incident identity is derived from UTC dispatch time plus a six-character hash of the source location; duplicate IDs in one response are skipped. Classification is keyword-based into critical-infrastructure, theft, violent-proximity, perimeter/vandalism, or general activity with corresponding severity. `SqliteCrimeDataSyncStore` persists only newly identified incidents in the recent window.

## Alert delivery

After saving, the client loads current integration settings. `CrimeAlertSms` is preferred; `CrimeAlertEmail` is fallback. It selects undispatched high-severity incidents within 0.4 miles of headquarters, sends one plain-text message per incident, and marks each dispatched only after successful sender delivery. Failed sends remain eligible for a later sync. The alert includes Central local time and a map URL.

## Failure and persistence boundaries

Caller cancellation propagates. A malformed individual CAD row or geocode failure does not abort the feed. A top-level CAD/provider/persistence failure propagates to the job runner; delivery failures are not marked successful. The public-address and URL policy of the article fetcher does not apply to these fixed trusted provider endpoints.

The provider's `web.littlerock.state.ar.us` certificate expired on 2026-12-01. API and Worker clients retain normal TLS validation except for the exact pinned CAD leaf certificate when the only chain error is expiration; hostname mismatches and all other certificate errors remain rejected. The pin is implemented by [`CrimeDataCertificatePolicy`](CrimeDataCertificatePolicy.md); in practice it stays active for the life of each handler (see that page). ArcGIS geocoding and all other hosts use normal certificate validation. Remove the pin exception after the CAD provider renews its certificate.
