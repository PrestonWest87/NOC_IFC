# ConusMap

## Overview

Shared MapLibre and deck.gl map component for all operational map surfaces. It uses an in-repository style with no remote style, sprites, glyphs, or tile requests; `maxBounds` and `renderWorldCopies={false}` keep the map within the contiguous United States. The local basemap includes Arkansas primary highways and secondary routes. Dynamic deck.gl layers are attached through `MapLibreOverlay` in overlaid mode, which renders on a dedicated canvas above the MapLibre basemap.

## Local map data

`web/scripts/build-basemap.mjs` reads pinned Census cartographic-boundary TopoJSON from `us-atlas`, keeps the contiguous 48 states plus DC, and emits the two checked-in, versioned boundary GeoJSON files under `web/public/maps/`:

- `conus-states-v1.geojson` — state fills and outlines for the full contiguous US.
- `arkansas-border-counties-v1.geojson` — county outlines for Arkansas and its six neighboring states.
- `arkansas-major-roads-v1.geojson` — a checked-in 2025 Census TIGER/Line snapshot of primary (`S1100`) and secondary (`S1200`) roads for Arkansas only; road names and route types are retained as feature properties.

`build-basemap.mjs` prebuilds the state/county boundaries and validates the checked-in roads snapshot. It runs for Vite development and production builds; the API/worker Docker build also generates and packages the county artifact so geographic filtering has the same offline-ready source. Nginx gzip-compresses and caches the versioned static data. Road features load from the local web container, not a remote tile service.

## Interface

| Prop | Type | Description |
|---|---|---|
| `layers` | `Layer[]` | deck.gl overlay layers; facility markers and selected hazard layers are rendered above the basemap. |
| `initialViewState` | `MapViewState` | Initial center, zoom, pitch, and bearing for the MapLibre camera. |
| `focus` | `{ longitude, latitude, zoom } \| null` | Optional. The camera flies here whenever the coordinates or zoom change (`initialViewState` applies only on mount). |
| `onClick` | deck.gl picking callback | Optional layer-picking handler. |
| `children` | `ReactNode` | Optional MapLibre children, such as a `Popup` (themed in `styles/index.css`). |
| `onHover` | deck.gl picking callback | Optional layer-hover handler. |
| `getTooltip` | deck.gl tooltip callback | Optional tooltip renderer for picked features. |
| `getCursor` | deck.gl cursor callback | Optional cursor renderer for map interactions. |
| `style` | `CSSProperties` | Map container sizing; defaults to full width and height. |
| `roadless` | `boolean` | Optional; removes only the explicit Arkansas road layers for the Fiber Incident Console. Existing callers keep the road default. |
| `onViewportChange` | `(bounds: [west, south, east, north]) => void` | Optional WGS 84 bbox emitted at mount and after `moveend` for viewport-scoped queries. |

The style paints a dark background, contiguous-US states and boundaries, muted lavender dashed county lines at closer zoom levels, and Arkansas roads. Dashed county lines remain distinct from solid steel-blue secondary routes and gold primary highways. The roads appear at regional and closer zoom levels, respectively.

The shared component passes layers to `MapLibreOverlay` with `interleaved: true` and no `beforeId`. Deck.gl markers and hazard polygons then draw above the basemap inside MapLibre's WebGL context. This avoids creating a second context per map.

`reuseMaps` keeps one MapLibre instance and moves it between pages. Without it, a removed map stayed in memory and the basemap GeoJSON was parsed again on each visit.

The component creates one deck.gl overlay per MapLibre instance and keeps it attached. Each page sets its layers and handlers, then clears them on unmount.

A new overlay on a reused map once read a stale canvas size and drew markers offset from the basemap. luma caches its canvas context on the WebGL context. It can record the canvas size before MapLibre resizes it. To prevent this, luma attaches to MapLibre's context with `autoResize` off, and the overlay resynchronizes the deck drawing buffer on every MapLibre `resize` event. Without that sync, layers draw scaled into a corner after the map grows.

Inside `<MapContainer weather>`, the component reads `MapWeatherContext`. When **Show radar** is on, it draws NOAA MRMS base-reflectivity WMS tiles from `opengeo.ncep.noaa.gov`. Tiles are about 1 km and update about every two minutes. A MapLibre layer sits beneath the invisible `noc-radar-slot` style layer, below every deck.gl layer.

Tiles load at the viewed zoom. Requests go up to zoom 8 and over-zoom beyond that. The map refreshes them every minute with a cache-busting query. It keeps the previous frame visible until the new frame's tiles load.

Dynamic hazard data is not stored in the map files. `setWorkerUrl` points MapLibre to Vite's emitted worker asset.

The component observes its map element and calls MapLibre's `resize()` when its dimensions change, keeping the basemap and deck.gl canvas aligned across responsive layouts and window-fill expansion.

Fiber Incident Console passes `roadless` and renders the API-provided fiber network and saved incident span snapshots as separate deck.gl layers.

It uses `onViewportChange` to request a view widened by one quarter on each side. The map keeps that area while the view stays inside it, so zooming in or making small pans does not trigger a new request.

Scrolling over any of these maps, including the endpoint picker in the incident wizard, zooms the map instead of scrolling the surrounding dialog. The page-local light/dark toggle changes only the background paint; red/yellow/green repair colors stay the same. Other map pages omit these props and keep the shared road overlay.

Every shared map polls `/maps/high-alert-weather-warnings` every 30 seconds. It draws current Tornado and Severe Thunderstorm Warning/Watch polygons above radar and below page-specific symbols. Watches draw beneath warnings.

The enclosing `MapContainer`'s **Show warnings** and **Show watches** toggles control these layers. If both are off, the map does not poll. Maps without weather toggles draw warnings only. `sharedAlerts={false}` disables the overlay for maps, such as Regional Grid, that draw their own NWS layers.

All maps share the `map-high-alert-weather-warnings` query. Multiple maps on screen therefore make one request per interval. The layer is not pickable and uses each feature's `fill_color`/`line_color` (default: translucent red fill and white outline). It is independent of page layer switches. If NWS CAP geometry is absent, the server compiler reconstructs polygons from county geocodes.

## Dependencies

- `@vis.gl/react-maplibre`
- `@deck.gl/maplibre` `MapLibreOverlay` and `useControl`
- `@deck.gl/core` map view and layer types
- Census 2017 boundaries redistributed by `us-atlas` 3.0.1 and decoded at build time with `topojson-client` 3.1.0
- `maplibre-gl` worker URL and `maplibre-gl/dist/maplibre-gl.css`
