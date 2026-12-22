# RegionalGridPage.tsx

**Source:** [`web/src/pages/RegionalGridPage.tsx`](../../../../web/src/pages/RegionalGridPage.tsx) and [`web/src/pages/regional-grid/`](../../../../web/src/pages/regional-grid/)

Regional Grid page at `#/regional-grid` (page permission `Regional Grid`). Covers Arkansas and the 50-mile outward border strip in its six neighboring states.

## Frame

`PageShell` with URL-backed tabs (`?tab=<id>`, via `useTabParam`). Tab ids are the `tab.regional-grid.*` grant ids in `utils/permissions.ts`; administrators see every tab. With no granted tabs, an empty state asks the user to request access.

| Tab id | Label | Component |
|---|---|---|
| `geospatial` | Geospatial overlay | `regional-grid/GeospatialTab.tsx` |
| `executive` | Executive dashboard | `regional-grid/ExecutiveTab.tsx` |
| `hazard` | Hazard analytics | `regional-grid/HazardTab.tsx` |
| `matrix` | Location matrix | `regional-grid/MatrixTab.tsx` |
| `alerts` | Weather alerts log | `regional-grid/AlertsTab.tsx` |
| `atmos` | Atmos weather | `regional-grid/AtmosTab.tsx` |

**Sync hazards** (header) posts `/regional/sync-hazards`. It appears on the Geospatial, Executive, and Hazard tabs (the grants that endpoint accepts) with `data.sync`, and refreshes every `regional-*` query.

`FeedNotices` states feed problems above every tab so a failed or stale feed never reads as "no alerts": NWS feed stale/error/missing (with last success, latest error, and retry time), NWS or SPC/USGS request failures, NWS and USGS coverage fallbacks, and on the Geospatial tab stale non-NWS feeds, WFCA wildfire status or request failure, compile failure (with retry), and alerts without a drawable boundary.

## Data (`useRegionalData`)

One hook owns the shared queries, layer toggles, filters, and derived data. Queries run only for the tabs that use them:

| Query | Endpoint | Refresh | Used by |
|---|---|---|---|
| `regional-locations` | `GET /regional/locations` | 2 min | all but Alerts |
| `regional-nws-layers` | `GET /regional/geojson?layers=nws_ar,nws_oos` (or `summary`) | 15 s | all but Matrix |
| `regional-other-layers` | `GET /regional/geojson?layers=spc_day1…,usgs_ar,usgs_oos` | 2 min | Geospatial (when toggled), Executive/Hazard (categorical and detailed SPC Days 1–3), Atmos (SPC Day 1–3) |
| `regional-weekly-outlook` | `GET /regional/outlook` | 5 min (NWS provider cache: 1 hour) | Executive, Hazard; authorized sites only |
| `regional-wildfires` | `GET /regional/wildfires` | 5 min | Geospatial, when Active wildfires is on |
| `regional-compile-map` | `POST /regional/compile-map` | 15 s with NWS layers on, 30 s analytics, else 2 min | Geospatial (with a hazard layer on), Executive, Hazard |

- GeoJSON, wildfire, and compile requests are not scoped to the map viewport (no `bbox` / `viewport_bounds`), so every layer and impacted site stays in view-independent results.
- The compile response is positional: `[processedGeo, {}, diagnostics, toggledSites, masterAffectedSites, analytics]`. The page reads positions 0, 2, 4, and 5 and derives the visible-site list itself.
- Expiry: CAP messages that are cancellations, expired, or not yet effective are dropped from processed geometry, affected sites, the log, and watched alerts. "Now" is the server time from the NWS response plus local elapsed time, ticking every 10 s.
- Filters (hazard event types, facility types, priorities) are stored as exclusions, so newly appearing values start selected. The site filter feeds the compile request, the map, the matrix, and the Atmos site list.

## Geospatial overlay

- Above the map, a collapsible **Layers and filters** panel (chevron in its header; collapsed it lists the layers that are on, and the state is remembered per browser): layer switches grouped as weather (AR warnings, AR watches/advisories, out-of-state strip, SPC Day 1), fire and geologic (WFCA wildfires, USGS earthquakes M2+),, then hazard-type, facility-type, and priority filter chips in three columns. Each switch shows a color swatch approximating the layer on the map and a one-line description; the panel header holds the RainViewer precipitation-loop switch and counts the map layers switched on. Layers start off on first visit; the switches are remembered per browser (`localStorage` key `regional-grid-layers`). The AR warnings and watches switches are instead the shared map **Show warnings** / **Show watches** state (`useMapWeather`), so the panel and the map's buttons always agree and the choice carries to other maps. Hazard labels show the server's `[OOS]` / `EQ (OOS)` tags as "Out of state" (`hazardText` in `geo.ts`); the tags stay in the data, where layer filtering matches them. The Iowa Mesonet radar overlay is the map's **Show radar** control (`MapControls`), top right beside Fullscreen. This map passes `sharedAlerts={false}` to [`ConusMap`](../components/ConusMap.md): it draws its own full NWS warning and watch layers, so the shared Tornado/Severe Thunderstorm overlay would only draw them twice.
- Map: `ConusMap` in `MapContainer`, including the shared local Arkansas road overlay. Official fire perimeters and estimated satellite footprints are drawn as areas; fires with neither appear as points. Hovering lists the picked feature plus every visible NWS polygon under the cursor (bounding-box index plus point-in-polygon test).
- **Impacted sites**: one row per site for the layers switched on, sorted by priority. From `xl` it sits beside the map at the same height (wider at `3xl`) and scrolls its own list; below that it follows the map. The map fills the viewport below the status bar (at least 460px), so scrolling past the controls leaves only the map and impacted sites in view.

## Executive dashboard

- Executive KPIs and current exposure charts follow the forecast outlook's selected site types, in addition to the active facility filters. Current warnings/alerts remain present-time status and do not change with the selected forecast date. A separate selected-day KPI row shows NWS coverage, precipitation, P1 forecast coverage, and tornado significant-hatch matches for the chosen date and site types.
- **AI executive weather briefing**: `POST /llm/executive-weather-brief` with current analytics/P1 count plus the selected `forecast_date` and validated `forecast_data` (`tab.regional-grid.executive` and `reports.generate`). It separates current hazards from the selected date's NWS/SPC forecast and remains visible across routine analytics/feed refreshes; it is scoped to the selected date, site types, and authorized facility membership. An empty response stopped by the provider's token limit is retried once with a larger output allowance bounded by the configured context window. Forecast selections, snapshots, and day briefs remain available while switching Regional Grid tabs.
- **Export PDF** is available in the executive briefing panel after generation for the current scope. It prints the scoped executive brief, exposure KPIs/charts, and selected-day forecast metrics/charts and forecast AI brief when available.
- SPC and NWS donuts and a district exposure bar chart (stacked by risk level when the district matrix is present).
- Shared `regional-grid/ForecastOutlook.tsx`, `ForecastCharts.tsx`, and `forecastMetrics.ts` show the seven-day authorized NWS outlook, selected-day priority charts for forecast coverage, precipitation, and forecast-text condition mentions, plus expandable site/period details. Users can select up to 20 authorized site types; when selected, the summary, day cards, site details, SPC matches, and charts are filtered to those types only. Per-type comparison charts remain alongside selected-scope priority charts; clearing the filter restores all authorized types. Days 1–2 add categorical, tornado/hail/wind probability, and significant-event hatch matches; Day 3 uses combined severe and significant-probability products. Matches use point-in-polygon checks against authorized site coordinates (no buffers) and display feed status so unavailable data is not confused with zero risk. Day 1–2 significant hatching marks at least a 10% probability within 25 miles for an EF2+ tornado, hail ≥2 inches, or wind ≥74 mph. These are outlook statistics, not facility-specific odds. The Day 3 product is combined, not separated by peril. NWS point forecasts are cached per coordinate for up to one hour; “Last checked” is IFC response time, not an NWS model-issuance timestamp. SPC Days 4–8, SPC fire weather, and WPC rainfall products are linked as national context but are not site-intersected.
- The Executive tab can generate a detailed, structured-Markdown selected-day AI brief on demand (`POST /llm/forecast-day-brief`, Executive tab + `reports.generate`); selected site types define the scope when present, and each selected type is analyzed separately. An empty token-limited response is retried once with a larger output allowance bounded by the configured context window. The Executive and Hazard outlooks can send the selected date using `POST /email/forecast-sitrep` (`email.send`); all metrics and charts are limited to selected types when filtered, otherwise they cover all authorized types. The email places analyst notes and the AI brief before the charts. Email metrics include coverage, precipitation, forecast-text mentions, and available SPC data; temperature ranges are not part of this selected-day email.
- **Executive SitRep** (`email.send`): `POST /email/regional-sitrep` with recipients, analytics, P1 count, the briefing (empty if none was generated), and analyst notes.
- Raw priority, district, and facility-type matrices (collapsed).

## Hazard analytics

Counts (sites impacted, P1 and P2 sites, unique hazards) cover the current authorization and facility-filter scope. The intersection table lists each unique site/hazard pair, including effective and expiry timestamps. Search spans the site, priority, district, type, hazard, severity, and timestamps; priority, site type, district, hazard, and severity also have dedicated filters. Every column is sortable, with priority and severity first by default. **Export CSV** keeps current hazard intersections as filtered/sorted rows, then adds a separate NWS selected-day summary row, one forecast row per site, and SPC summary rows when available. Forecast rows follow the outlook's selected site-type scope (or all authorized types when unfiltered); local hazard-table filters do not alter the selected-day forecast scope. Periods for a site are combined in its CSV row, and formula prefixes are escaped.

The **AI hazard and forecast operational brief** (`POST /llm/hazard-weather-brief`) requires `reports.generate` in addition to the Regional Grid page and Hazard tab grants. It uses all current intersections in the active facility-filter scope—not the table's local search or filters—and includes up to 100 priority-ranked records. It also includes the selected forecast date, metrics and SPC data for the outlook's selected site types (or all authorized types), plus up to 50 prioritized named site forecasts. P1 sites come first; generating stations/power plants and fiber cabinets/huts are emphasized within each priority tier. The prompt targets a complete brief of at most 350 words, samples prioritized site details, and retains full-scope counts and truncation notices. If the provider reports output-token truncation, generation retries once with a compact prompt; if that retry is also blank at the token limit, it makes one final context-bounded larger-output retry. Any nonempty truncated text is returned with a prominent partial-brief warning. Provider failures or remaining empty output remain errors. The brief explains expected conditions versus active hazards and clarifies that a map-geometry intersection is situational awareness, not proof of damage or a facility-specific probability. It can generate from forecast data when there are no current hazard intersections.

**Export PDF** remains visible in the brief panel and is enabled after a brief for the current scope has generated; it opens the browser print dialog, where you can choose **Save as PDF**. The print-ready executive report includes a title/header, preparation and forecast scope, KPI summary, the generated Markdown brief, priority and hazard-frequency charts, compact selected-day NWS/SPC charts, and priority-ranked site detail tables. Content paginates naturally without forced section page breaks; the application shell is removed from print layout to avoid trailing blank pages. The report retains the source-scope, data-freshness, geometry, and probability caveats. The generated brief is associated with its selected forecast date, site-type scope, and authorized facility membership. Routine feed/metric updates leave the saved text visible; regenerate when those updates should refresh the assessment.

Above the current-impact table, the shared outlook shows up to seven days of NWS point forecasts for authorized sites and site intersections with SPC Days 1–3. Forecast-text keyword indicators are descriptive only, not a severity score; current NWS alerts remain separate. The selected-day email can also be sent from this tab with `email.send`. **Priority hazard SitRep** (`email.send`) posts the first 50 priority-ordered rows to `/email/hazard-sitrep`.

## Location matrix

All filtered sites with type, district, priority, and current SPC risk, sorted by risk then priority, with a text filter.

## Weather alerts log

`GET /regional/weather-alerts-log` (15 s), filtered to current messages. Selecting an alert shows its message type, severity and certainty, issued / effective / expires / expected end times, description, and instructions. A failed request or stale feed is stated instead of showing "no alerts".

## Atmos weather

- **Watch list**: NWS event types (a fixed list plus active events) saved per user with `GET` / `POST /regional/weather-prefs`. Edits stay local until saved; **Browser notifications** requests notification permission.
- **Watched alerts**: current NWS features matching the watch list (up to 20 shown).
- **7-day site forecast**: `GET /regional/forecast?lat&lon` (5 min) for a filtered site, defaulting to `LR - Campus`, with a collapsible detailed forecast. Missing/out-of-range coordinates are called out separately; an NWS lookup failure is not presented as a coordinate error.
- **SPC convective outlooks** Day 1–3 on a map, and a Windy.com live radar embed.
