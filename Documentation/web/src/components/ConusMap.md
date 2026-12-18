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

The style paints a dark background, contiguous-US states and boundaries, muted lavender dashed county lines once zoomed in, and Arkansas roads. The dashed county lines remain distinct from solid steel-blue secondary routes and gold primary highways, which appear at regional and closer zoom levels respectively. The shared component passes map layers to `MapLibreOverlay` with `interleaved: true` and no `beforeId`, so deck.gl markers and hazard polygons draw above the basemap inside MapLibre's own WebGL context rather than opening a second context per map. `reuseMaps` keeps one MapLibre instance and moves it between pages; a removed map otherwise stayed in memory and the basemap GeoJSON was re-parsed on every visit. The deck.gl overlay is created once per MapLibre instance and stays attached; each page sets its layers and handlers and clears them on unmount. (A new overlay on a reused map read a stale canvas size, because luma caches its canvas context on the WebGL context, and drew markers offset from the basemap.) luma attaches to MapLibre's context with `autoResize` off and can record the canvas size before MapLibre resizes it, so the overlay re-syncs the deck drawing buffer to the canvas on every MapLibre `resize` event (otherwise layers drew scaled into a corner after moving to a larger map). Inside a `<MapContainer weather>`, it reads `MapWeatherContext` and, while **Show radar** is on, draws NOAA MRMS base-reflectivity WMS tiles (`opengeo.ncep.noaa.gov`, ~1 km, updated about every 2 minutes) as a MapLibre layer inserted beneath the invisible `noc-radar-slot` style layer, so it stays under every deck.gl layer. Tiles load at the viewed zoom (requested up to zoom 8, over-zoomed beyond), refresh every minute with a cache-busting query, and keep the previous frame drawn beneath until the new frame's tiles have loaded. Dynamic hazard data is not baked into the map files. `setWorkerUrl` points MapLibre at Vite's emitted worker asset.

The component observes its map element and calls MapLibre's `resize()` when its dimensions change, keeping the basemap and deck.gl canvas aligned across responsive layouts and window-fill expansion.

Fiber Incident Console passes `roadless`, renders its API-provided fiber network and saved incident span snapshots as independent Deck.gl layers, and uses `onViewportChange` to request the view widened by a quarter on each side, keeping that area while the view stays inside it so zooming in and small pans do not refetch. Scrolling over any of these maps, including the endpoint picker inside the incident wizard, zooms the map rather than scrolling the surrounding dialog. Its page-local light/dark toggle changes the background paint only, so red/yellow/green repair colors remain stable. Other map pages omit these props and retain the shared roadway view.

Every shared map polls `/maps/high-alert-weather-warnings` every 30 seconds and draws current Tornado and Severe Thunderstorm Warning and Watch polygons above radar (watches beneath warnings) and below page-specific symbols, as the enclosing `MapContainer`'s **Show warnings** / **Show watches** toggles allow; with both off it does not poll. Maps without the weather toggles draw warnings only. `sharedAlerts={false}` turns the overlay off for a map that draws its own NWS layers (the Regional Grid). All maps share one query (`map-high-alert-weather-warnings`), so several maps on screen make one request per interval. The layer is not pickable, uses each feature's `fill_color`/`line_color` (defaults: translucent red fill, white outline), and is independent of page layer switches. The server compiler reconstructs polygons from county geocodes when NWS CAP geometry is absent.

## Dependencies

- `@vis.gl/react-maplibre`
- `@deck.gl/maplibre` `MapLibreOverlay` and `useControl`
- `@deck.gl/core` map view and layer types
- Census 2017 boundaries redistributed by `us-atlas` 3.0.1 and decoded at build time with `topojson-client` 3.1.0
- `maplibre-gl` worker URL and `maplibre-gl/dist/maplibre-gl.css`
