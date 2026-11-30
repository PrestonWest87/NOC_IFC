# `RegionalWildfireQueries`

**Source:** [`src/NocIfc.Application/Features/Regional/RegionalWildfireQueries.cs`](../../../../../src/NocIfc.Application/Features/Regional/RegionalWildfireQueries.cs)

## Purpose

Loads the wildfire GeoJSON snapshot and optionally filters incidents, perimeters, and footprints to a WGS84 viewport.

## Behavior

The bounding box uses the shared `RegionalDataQueries.ParseBoundingBox` validator. Incident points require finite longitude/latitude inside the box; perimeter/footprint geometries use `RegionalGeoJsonViewportFilter`. Invalid/missing geometry is retained conservatively rather than incorrectly hiding a feature. Provider fetch, public-address validation, caching, and last-good behavior belong to the infrastructure client.
