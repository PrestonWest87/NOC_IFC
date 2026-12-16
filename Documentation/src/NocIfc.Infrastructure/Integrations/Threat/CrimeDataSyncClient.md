# `NocIfc.Infrastructure/Integrations/Threat/CrimeDataSyncClient.cs`

**Source:** [`src/NocIfc.Infrastructure/Integrations/Threat/CrimeDataSyncClient.cs`](../../../../../src/NocIfc.Infrastructure/Integrations/Threat/CrimeDataSyncClient.cs)

## Responsibility

Implements `ICrimeDataSyncProvider` by fetching Little Rock CAD incidents, geocoding them through ArcGIS, persisting a bounded recent window, and sending perimeter notifications through `IEmailSender`. The alert center is the configured Little Rock headquarters coordinate (`34.6755, -92.3235`), not each monitored site.

## Sync path

`SyncAsync` posts an explicit zero-length body to `https://web.littlerock.gov/pub/Home/CadEvents`, converts CAD text fields to plain text with `FeedText.ToPlainText`, caps the JSON response at 16 MiB, and requires an array. Its outcome includes HTTP status, elapsed milliseconds, parsed rows, added incidents, and dispatched alerts for source-freshness recording. It examines rows independently: malformed/non-object rows, invalid dispatch dates, and entries older than 168 hours are skipped. `dispatchDate` is parsed as local `America/Chicago` time and converted to UTC. The location is geocoded with a five-second timeout and a 1 MiB response bound. A process-local, lock-protected 500-entry LRU caches both exact and approximate results. If ArcGIS fails, an approximate point is generated near headquarters and the title is marked `(Approx Loc)`.

Incident identity is derived from UTC dispatch time plus a six-character hash of the source location; duplicate IDs in one response are skipped. Classification is keyword-based into critical-infrastructure, theft, violent-proximity, perimeter/vandalism, or general activity with corresponding severity. `SqliteCrimeDataSyncStore` persists only newly identified incidents in the recent window.

## Alert delivery

After saving, the client loads current integration settings. `CrimeAlertSms` is preferred; `CrimeAlertEmail` is fallback. It selects undispatched high-severity incidents within 0.4 miles of headquarters, sends one plain-text message per incident, and marks each dispatched only after successful sender delivery. Failed sends remain eligible for a later sync. The alert includes Central local time and a map URL.

## Failure and persistence boundaries

Caller cancellation propagates. A malformed individual CAD row or geocode failure does not abort the feed. A top-level CAD/provider/persistence failure propagates to the job runner; delivery failures are not marked successful. The sync logs the failing stage, provider status, response size, row counts, geocoding fallback counts, alert-delivery counts, and elapsed time. It does not log incident addresses, recipient values, or response bodies.

API and Worker clients use standard platform TLS chain and hostname validation for the CAD and ArcGIS hosts. The former `web.littlerock.state.ar.us` hostname no longer matches the provider certificate; the current CAD endpoint is `web.littlerock.gov`. Certificate failures are logged with the provider hostname, policy error flags, and chain status, then rejected. See [`CrimeDataCertificatePolicy`](CrimeDataCertificatePolicy.md).
