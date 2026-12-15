# `NocIfc.Infrastructure/Integrations/Weather/ArkansasFireCoverage.cs`

**Source:** [`src/NocIfc.Infrastructure/Integrations/Weather/ArkansasFireCoverage.cs`](../../../../../src/NocIfc.Infrastructure/Integrations/Weather/ArkansasFireCoverage.cs)

## Purpose and data source

Implements `IRegionalCountyGeometryProvider` and supplies the shared Arkansas-plus-border-corridor spatial predicate used by NWS/USGS and WFCA ingestion. `LoadBundled()` reads the embedded `arkansas-border-counties-v1.geojson` resource, retaining county geometries keyed by county FIPS for Arkansas and its six neighbors: Louisiana, Texas, Mississippi, Missouri, Oklahoma, and Tennessee. Arkansas state FIPS `05` polygons are separately indexed for exact state containment. `Current` exposes a lazy process singleton.

## Point coverage

- `IncludesArkansasPoint` rejects non-finite/out-of-range WGS84 coordinates and quickly checks Arkansas bounds before point-in-polygon testing. Polygon holes are excluded; boundary points count as included.
- `IncludesBorderPoint` accepts only valid coordinates inside a coarse 50-mile bounding rectangle, rejects points already inside Arkansas, then measures distance to every Arkansas county-ring segment and accepts distances at most 50 miles.
- `IncludesPoint` is the union of Arkansas and buffer results.

County edges are projected with an ellipsoidal geodesic calculation centered on the Arkansas dataset extent. Rings are projected once when the resource loads, avoiding repeated transformation per event. The 50-mile bounding rectangle is a fast prefilter; final border inclusion uses point-to-segment distance.

## Alert geometry scope

`TryGetAlertGeometryScope` recursively reads GeoJSON Point, MultiPoint, LineString, MultiLineString, Polygon, MultiPolygon, and GeometryCollection shapes. It first rejects malformed/empty coordinates and disjoint bounding boxes. Any point inside Arkansas, a geometry containing an Arkansas county representative point, or a segment intersecting an Arkansas boundary is scoped `arkansas`. Otherwise a point or segment within 50 miles of the Arkansas county boundary is scoped `border`; structurally valid geometry outside both regions returns `true` with `scope == null`. `false` means unusable geometry and lets the caller attempt county/state fallback.

The geometry collection is used to measure projected distances and segment intersections against county boundaries. It does not interpret arbitrary CRS metadata; all supplied coordinates are expected to be WGS84 longitude/latitude.

## Validation and operational constraints

Missing/invalid bundled geometry fails construction so the Worker cannot silently run with no geographic coverage. County rows with FIPS/geometry are retained for downstream counties-code fallback; malformed or non-Arkansas county boundaries are not used in the Arkansas polygon test. See [`RegionalHazardSyncClient`](RegionalHazardSyncClient.md) and [`WfcaWildfireClient`](WfcaWildfireClient.md) for consumers.
