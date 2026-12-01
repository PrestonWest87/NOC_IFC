# `RegionalGeoJsonViewportFilter`

**Source:** [`src/NocIfc.Application/Features/Regional/RegionalGeoJsonViewportFilter.cs`](../../../../../src/NocIfc.Application/Features/Regional/RegionalGeoJsonViewportFilter.cs)

## Purpose

Implements dependency-free GeoJSON current-alert, viewport-intersection, and point-coverage checks shared by regional map queries.

## Geometry behavior

Supports Point/MultiPoint, LineString/MultiLineString, Polygon/MultiPolygon, and GeometryCollection. Intersection returns three states: intersecting, not intersecting, or unknown/malformed; filtering keeps unknown geometries conservatively. Polygon point coverage handles outer rings and holes, treats boundaries as covered, and uses a small numeric tolerance for segment checks.

## Alert lifecycle

`FilterCurrentAlerts` removes canceled messages, expired alerts, and alerts whose effective time is in the future. Invalid date text does not manufacture an expiry; callers retain the feature unless another rule excludes it.
