# `NocIfc.Api/Controllers/Regional/RegionalController.cs`

**Source:** [`src/NocIfc.Api/Controllers/Regional/RegionalController.cs`](../../../../../src/NocIfc.Api/Controllers/Regional/RegionalController.cs)

## Route and site scope

Base `/api/v1/regional`; class requires Regional Grid page. Location reads and map compilation pass the authenticated user's allowed site types into `FacilityDirectoryCommands`; returned map inputs are rebuilt from those authorized database rows.

## Actions and tab grants

- `GET locations`: allowed from any Regional Grid tab.
- `GET geojson`: Geospatial Map, Executive Dash, Hazard Analytics, Weather Alerts Log, or Atmos Weather. It validates requested layers/bbox and returns viewport-scoped cache data.
- `GET weather-alerts-log`: Weather Alerts Log.
- `GET forecast`: Atmos Weather; validates finite geographic coordinates and returns cached NWS periods for one point.
- `GET outlook`: Executive Dash or Hazard Analytics; resolves caller-authorized monitored locations and returns their seven-day NWS forecast periods with per-site coverage status.
- `GET wildfires`: Geospatial Map; optional bounds are validated and filtered against active WFCA data.
- `POST compile-map`: any Regional Grid tab; compiles the positional six-element frontend contract using caller-authorized locations.
- `POST sync-hazards`: Geospatial Map/Executive Dash/Hazard Analytics plus `data.sync`; provider errors map to generic 502 and caller cancellation propagates.
- `GET site-types`: page permission only.
- `GET/POST weather-prefs`: Atmos Weather; preferences are keyed to the authenticated username and POST rejects null/non-string list values.

Argument/bounds errors use 400 or 422 according to the existing endpoint contract. Feed polling/freshness, CAP lifecycle, geometry filtering, and six-position map response details are described in [Regional API](../../../../reference/API.md) and [map architecture](../../../../architecture/ARCHITECTURE.md).
