# `NocIfc.Infrastructure/Integrations/Weather/WfcaWildfireClient.cs`

**Source:** [`src/NocIfc.Infrastructure/Integrations/Weather/WfcaWildfireClient.cs`](../../../../../src/NocIfc.Infrastructure/Integrations/Weather/WfcaWildfireClient.cs)

## Types and cache lifetime

`WfcaWildfireClient` implements `IRegionalWildfireProvider`; `WfcaWildfireSnapshotCache` is the singleton shared cache used by the Worker's client and the hazard-notification code. `GetActiveWildfiresJsonAsync` serializes refreshes through a semaphore, serves a five-minute snapshot, and records last-success/error metadata. A failed refresh returns the previous good dataset with `meta.status = stale`; before any good result it returns empty collections with `error`. Cancellation propagates. `InvalidateAsync` clears only the short-lived current response, preserving last-good data.

## WFS acquisition and bounds

The client requests WFCA WFS layers `WFCA:WFIGS_Incidents`, `WFCA:WFIGS_Perimeters`, and, when incidents exist, `WFCA:FIRMS_Footprints` inside `ArkansasFireCoverage.WfsBounds`. Requests send `Accept: application/json` and `User-Agent: NOC-IFC/2.0` (HttpClient sends none by default). It requests GeoJSON/EPSG:4326, uses stable per-layer ordering, and pages 2,000 features at a time. At most 20 pages/40,000 features and 32 MiB per response are accepted; malformed FeatureCollections, HTTP errors, or pagination overflow fail the refresh. Automatic redirects are disabled by Worker composition.

## Normalization and selection

An incident is retained only for `incidenttypecategory=WF`, non-stale rows, and less than 100% containment. Coordinates use reported geometry first and initial longitude/latitude as fallback, then must fall in Arkansas or its 50-mile buffer. Acreage prefers WFCA reported acres and falls back to discovery acres. IRWIN identifiers are normalized for joins.

Perimeter shards are grouped by IRWIN ID and matched to incidents; footprint records are limited to `newest`/`recent` and <=48 hours, skipped when a perimeter exists, and grouped with sensor/count/acres metadata. Small fires at or below one acre are suppressed unless their perimeter or incident point is within one mile of a monitored site. If facility lookup fails, small-fire suppression is skipped rather than discarding all valid feed data.

## Geometry behavior and response shape

Output contains `incidents`, `perimeters`, and `footprints` arrays plus `meta` with status, last success, last error, and 50-mile coverage. Geometry readers support points, lines, polygon rings, multi-geometries, and geometry collections for validation/distance testing. Point-in-ring handles polygon holes; perimeter distance is computed against segment geometry in a local planar approximation, while incident coordinates use Haversine distance. Multiple polygon shards are combined as a `MultiPolygon`, not topologically dissolved; unsupported geometry combinations fall back to `GeometryCollection`. That merge limitation is recorded by the source `shortcut:` comment.

## Related code

- [`ArkansasFireCoverage`](ArkansasFireCoverage.md) owns the authoritative coverage/bounds geometry.
- [`RegionalHazardSyncClient`](RegionalHazardSyncClient.md) sends site-proximity alerts and invalidates cache after regional refresh.
- [`RegionalWildfireQueries`](../../../NocIfc.Application/Features/Regional/RegionalWildfireQueries.md) exposes the dataset to authorized API callers.
