# `RegionalMapQueries`

**Source:** [`src/NocIfc.Application/Features/Regional/RegionalMapQueries.cs`](../../../../../src/NocIfc.Application/Features/Regional/RegionalMapQueries.cs)

## Purpose

Compiles the six-position Regional Grid response from authorized site rows, selected hazard feeds, and optional analytics. It also builds the shared high-alert map layer from current Tornado and Severe Thunderstorm Warning and Watch polygons, including county-derived geometry.

## Compile flow

1. Normalize toggles, analytics flag, viewport, caller-authorized site rows, and selected NWS events. Submitted map rows are rebuilt from authorized database locations rather than trusted as site data.
2. If a legacy feed snapshot is supplied, filter it locally; otherwise request only layers required by toggles/analytics. Wildfire data is requested only when enabled or analytics require it.
3. Use a versioned cache key over authorized rows, toggles, viewport, feed metadata, NWS signatures, and wildfire metadata. The process-local cache expires after 120 seconds and stores at most 16 entries.
4. Normalize NWS warnings/watches, reconstruct missing alert geometry from county FIPS, retain unresolved zone alerts as diagnostics, add SPC/fire-risk/wildfire/earthquake hazards (a wildfire incident without a perimeter is drawn as a fixed 0.03° ellipse around its point; fires of one acre or less are already filtered out by the wildfire client), and intersect them with site coordinates.
5. Return `[processedGeo, {}, diagnostics, toggledAffectedSites, masterAffectedSites, analytics]`; the frontend consumes these positions by index.

## Important constraints

All map rows are filtered against `authorizedLocations` before analytics. Viewport filtering applies to sites and geometry unless full analytics are requested. County fallback is limited to Arkansas and the six neighboring states; geometry helpers live in `RegionalGeoJsonViewportFilter`.

## Shared high-alert warning layer

`GetHighAlertWeatherWarningsAsync` runs the same compile with the `warn` and `oos` toggles on, `Tornado Warning`, `Severe Thunderstorm Warning`, `Tornado Watch`, and `Severe Thunderstorm Watch` selected, and an empty site list, then returns the features of the `ar_warn`, `oos_warn`, `ar_watch`, and `oos_watch` layers as one GeoJSON FeatureCollection (with their `fill_color`/`line_color` properties). A PDS watch is filed under `*_warn`, so clients tell warnings from watches by `properties.event`. Because it goes through `CompileAsync`, it shares the process-local compile cache and the same NWS freshness, expiry, and county-geometry rules as the Regional Grid. No site data is included, so the result does not depend on the caller's site-type scope.
