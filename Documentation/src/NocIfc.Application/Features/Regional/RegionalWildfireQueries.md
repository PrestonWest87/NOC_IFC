# `RegionalWildfireQueries`

**Source:** [`src/NocIfc.Application/Features/Regional/RegionalWildfireQueries.cs`](../../../../../src/NocIfc.Application/Features/Regional/RegionalWildfireQueries.cs)

## Purpose

Loads the wildfire GeoJSON snapshot, removes fires at or below one acre, and optionally filters incidents, perimeters, and footprints to a WGS84 viewport.

## Behavior

Fires reporting one acre or less are dropped from every response, along with perimeters and footprints that share their IRWIN ID or report one acre or less themselves. This is display-only: proximity alerting reads the provider snapshot directly. The bounding box uses the shared `RegionalDataQueries.ParseBoundingBox` validator. Incident points require finite longitude/latitude inside the box; perimeter/footprint geometries use `RegionalGeoJsonViewportFilter`. Invalid/missing geometry is retained conservatively rather than incorrectly hiding a feature. Provider fetch, public-address validation, caching, and last-good behavior belong to the infrastructure client.
