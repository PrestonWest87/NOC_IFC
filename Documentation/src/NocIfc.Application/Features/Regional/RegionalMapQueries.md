# `RegionalMapQueries`

**Source:** [`src/NocIfc.Application/Features/Regional/RegionalMapQueries.cs`](../../../../../src/NocIfc.Application/Features/Regional/RegionalMapQueries.cs)

## Purpose

Compiles the six-position Regional Grid response from authorized site rows, selected hazard feeds, and optional analytics. It also builds the shared high-alert map layer from current Tornado and Severe Thunderstorm Warning and Watch polygons, including county-derived geometry.

## Compile flow

1. Normalize toggles, analytics flag, viewport, caller-authorized site rows, and selected NWS events. Submitted map rows are rebuilt from authorized database locations rather than trusted as site data.
2. If a legacy feed snapshot is supplied, filter it locally; otherwise request only layers required by toggles/analytics. Wildfire data is requested only when enabled or analytics require it.
3. Use a versioned cache key over authorized rows, toggles, viewport, feed metadata, NWS signatures, and wildfire metadata. The process-local cache expires after 120 seconds and stores at most 16 entries.
4. Normalize NWS warnings and watches. Reconstruct missing alert geometry from county FIPS and keep unresolved zone alerts as diagnostics. Add SPC, fire-risk, wildfire, and earthquake hazards, then intersect them with site coordinates. A wildfire without a perimeter is drawn as a fixed 0.03° ellipse around its point. The wildfire client already filters out fires of one acre or less.
5. Return `[processedGeo, {}, diagnostics, toggledAffectedSites, masterAffectedSites, analytics]`; the frontend consumes these positions by index.

## Important constraints

All map rows are filtered against `authorizedLocations` before analytics. Viewport filtering applies to sites and geometry unless full analytics are requested. County fallback is limited to Arkansas and the six neighboring states; geometry helpers live in `RegionalGeoJsonViewportFilter`.

## Shared high-alert warning layer

`GetHighAlertWeatherWarningsAsync` uses the same compile path with the `warn` and `oos` toggles enabled and an empty site list. It selects `Tornado Warning`, `Severe Thunderstorm Warning`, `Tornado Watch`, and `Severe Thunderstorm Watch`.

It returns features from the `ar_warn`, `oos_warn`, `ar_watch`, and `oos_watch` layers in one GeoJSON FeatureCollection. The features include `fill_color` and `line_color`. A PDS watch is filed under `*_warn`, so clients distinguish warnings from watches by `properties.event`.

The method uses `CompileAsync`, so it shares the process-local compile cache and the Regional Grid's NWS freshness, expiry, and county-geometry rules. It returns no site data and does not depend on the caller's site-type scope.
