# `NocIfc.Api/Controllers/MapWeatherAlertsController.cs`

**Source:** [`src/NocIfc.Api/Controllers/MapWeatherAlertsController.cs`](../../../../src/NocIfc.Api/Controllers/MapWeatherAlertsController.cs)

## Route and permissions

Base `/api/v1/maps`; callers need at least one page permission for a page that renders a shared map: Threat Telemetry, Regional Grid, AIOps RCA, Resource Allocation, or Settings & Admin.

## Action

- `GET high-alert-weather-warnings`: returns active Tornado and Severe Thunderstorm Warning and Watch polygons from `RegionalMapQueries` as a GeoJSON FeatureCollection. The shared `ConusMap` polls this route every 30 seconds.
