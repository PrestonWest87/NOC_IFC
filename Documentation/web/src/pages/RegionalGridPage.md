# RegionalGridPage.tsx

**Source:** [`web/src/pages/RegionalGridPage.tsx`](../../../../web/src/pages/RegionalGridPage.tsx) and [`web/src/pages/regional-grid/`](../../../../web/src/pages/regional-grid/). The grouped files include `ExecutiveBriefPrintDocument.tsx`, `FeedNotices.tsx`, `ForecastPrintCharts.tsx`, `executiveScope.ts`, `hazardAnalytics.ts`, `printRegionalReport.ts`, and `useRegionalData.ts`.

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

`FeedNotices` shows feed problems above every tab. A failed or stale feed is never presented as "no alerts." Notices cover:

- missing, stale, or failed NWS feeds, with last success, latest error, and retry time;
- NWS, SPC, or USGS request failures;
- NWS and USGS coverage fallbacks;
- on the Geospatial tab, stale non-NWS feeds, WFCA wildfire status/failure, compile failure with retry, and alerts without drawable boundaries.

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
- **Expiry:** The page drops cancelled, expired, or not-yet-effective CAP messages from processed geometry, affected sites, the log, and watched alerts.

  "Now" is the server time from the NWS response plus local elapsed time. It updates every 10 seconds.
- Filters (hazard event types, facility types, priorities) are stored as exclusions, so newly appearing values start selected. The site filter feeds the compile request, the map, the matrix, and the Atmos site list.

## Geospatial overlay

- Above the map, the collapsible **Layers and filters** panel has a chevron in its header. When collapsed, it lists the layers that are on. Its state is remembered per browser.

  Layer switches are grouped by weather (AR warnings, AR watches/advisories, out-of-state strip, SPC Day 1) and fire/geology (WFCA wildfires, USGS earthquakes M2+). Hazard-type, facility-type, and priority filter chips appear in three columns.

  Each switch shows a color swatch that approximates the map layer and a one-line description. The panel header contains the RainViewer precipitation-loop switch and a count of enabled map layers. Layers start off on the first visit. The browser saves layer selections in `localStorage` under `regional-grid-layers`.

  The AR warnings/watches switches use the shared **Show warnings** / **Show watches** state from `useMapWeather`. The panel and map buttons stay in sync, and the setting carries to other maps.

  Hazard labels display server tags `[OOS]` and `EQ (OOS)` as "Out of state" through `hazardText` in `geo.ts`. The tags remain in the data so layer filtering can match them.

  **Show radar** in `MapControls`, at the top right beside Fullscreen, controls the Iowa Mesonet radar overlay. This map passes `sharedAlerts={false}` to [`ConusMap`](../components/ConusMap.md) because it draws its own full NWS warning/watch layers. The shared Tornado/Severe Thunderstorm overlay would otherwise draw them twice.
- Map: `ConusMap` in `MapContainer`, including the shared local Arkansas road overlay. Official fire perimeters and estimated satellite footprints are drawn as areas; fires with neither appear as points. Hovering lists the picked feature plus every visible NWS polygon under the cursor (bounding-box index plus point-in-polygon test).
- **Impacted sites**: one row per site for the layers switched on, sorted by priority. From `xl` it sits beside the map at the same height (wider at `3xl`) and scrolls its own list; below that it follows the map. The map fills the viewport below the status bar (at least 460px), so scrolling past the controls leaves only the map and impacted sites in view.

## Executive dashboard

- Executive KPIs and current exposure charts follow the forecast outlook's selected site types, in addition to the active facility filters. Current warnings/alerts remain present-time status and do not change with the selected forecast date. A separate selected-day KPI row shows NWS coverage, precipitation, P1 forecast coverage, and tornado significant-hatch matches for the chosen date and site types.
- **AI executive weather report**: `POST /llm/executive-weather-brief` receives aggregate current exposure/alert counts and aggregate metrics for the selected `forecast_date` (`tab.regional-grid.executive` and `reports.generate`). Current status and selected-day forecast remain separate. The report keeps decision-useful detail in plain language, while excluding facility names/IDs, districts, facility-type breakdowns, and raw field names. Its reader-centered guidance follows [ISO 24495-1:2023](https://www.iso.org/standard/78907.html). It remains visible across routine analytics/feed refreshes; an empty response stopped by the provider's token limit is retried once with a larger output allowance bounded by the configured context window. Forecast selections, snapshots, and day briefs remain available while switching Regional Grid tabs.
- **Export PDF** is available after a report is generated for the current scope. The portrait PDF contains the report, a small set of aggregate current-exposure measures, and selected-day forecast measures when available. It omits district charts, per-type charts, the duplicate selected-day AI brief, and the per-site forecast table. The branded cover uses the configured organization logo/name and brand colors; report prose is emoji-cleaned before print.
- SPC and NWS donuts and a district exposure bar chart (stacked by risk level when the district matrix is present).
- Shared `regional-grid/ForecastOutlook.tsx`, `ForecastCharts.tsx`, and `forecastMetrics.ts` show the seven-day authorized NWS outlook, selected-day priority charts for forecast coverage, precipitation, and forecast-text condition mentions, plus expandable site/period details. Users can select up to 20 authorized site types; when selected, the summary, day cards, site details, SPC matches, and charts are filtered to those types only. Per-type comparison charts remain alongside selected-scope priority charts; clearing the filter restores all authorized types. Days 1–2 add categorical, tornado/hail/wind probability, and significant-event hatch matches; Day 3 uses combined severe and significant-probability products. Matches use point-in-polygon checks against authorized site coordinates (no buffers) and display feed status so unavailable data is not confused with zero risk. Day 1–2 significant hatching marks at least a 10% probability within 25 miles for an EF2+ tornado, hail ≥2 inches, or wind ≥74 mph. These are outlook statistics, not facility-specific odds. The Day 3 product is combined, not separated by peril. NWS point forecasts are cached per coordinate for up to one hour; “Last checked” is IFC response time, not an NWS model-issuance timestamp. SPC Days 4–8, SPC fire weather, and WPC rainfall products are linked as national context but are not site-intersected.
- The Executive tab can generate a detailed, structured-Markdown selected-day AI brief on demand (`POST /llm/forecast-day-brief`, Executive tab + `reports.generate`); selected site types define the scope when present, and each selected type is analyzed separately. An empty token-limited response is retried once with a larger output allowance bounded by the configured context window. The Executive and Hazard outlooks can send the selected date using `POST /email/forecast-sitrep` (`email.send`); all metrics and charts are limited to selected types when filtered, otherwise they cover all authorized types. The email places analyst notes and the AI brief before the charts. Email metrics include coverage, precipitation, forecast-text mentions, and available SPC data; temperature ranges are not part of this selected-day email.
- **Executive SitRep** (`email.send`): `POST /email/regional-sitrep` with recipients, analytics, P1 count, the briefing (empty if none was generated), and analyst notes.
- Raw priority, district, and facility-type matrices (collapsed).

## Hazard analytics

One multi-select site-type control is the Hazard tab's authoritative scope. Selecting up to 20 authorized types applies to current intersections and KPIs, the selected-day NWS/SPC outlook, impact charts, per-type current/forecast summaries, priority site callouts, recommendations, AI brief, PDF, CSV, and hazard SitRep. Clearing the selection restores all authorized types. When all-type scope contains more than 20 types, aggregate totals still cover all authorized sites while per-type detail is capped at 20.

Current exposure charts show sites with mapped overlaps by operational priority, intersection frequency by hazard, and exposed sites by type. The per-type table adds monitored-site and mapped-overlap counts, current intersections, P1/P2 exposure, frequent current labels, selected-day forecast coverage, forecast-text indicators, and SPC matches. Priority callouts combine named current mapped overlaps with matching selected-day site forecasts; neither is a damage or facility-impact determination.

The reviewed response checklist groups evidence-triggered recommendations into **Before / prepare**, **During the event**, **Immediately afterward**, and **Following hours**. Triggers come only from supplied current mapped labels and selected-day NWS forecast text; no detected keyword is not an all-clear. Recommendations direct operators to current NWS/local authority instructions and site procedures and do not claim a site is damaged.

The intersection table lists unique site/hazard pairs, including effective and expiry timestamps. Search spans site, priority, district, type, hazard, severity, and timestamps; priority, district, hazard, and severity filters plus sorting narrow only the table. These local filters do not change KPIs, forecasts, charts, recommendations, or brief/PDF/SitRep scope. **Export CSV** includes a shared-scope summary, per-type summaries, weather recommendations, current intersections filtered by the local table controls, and selected-scope NWS forecast/SPC records when available. Forecast periods for a site are combined in its row, and formula prefixes are escaped.

The **AI hazard and forecast operational brief** (`POST /llm/hazard-weather-brief`) requires `reports.generate` in addition to the Regional Grid page and Hazard tab grants. It receives the shared selected-type scope (or all authorized types), current per-type counts and leading labels, up to 100 priority-ranked current intersections, validated metrics/SPC data for the selected forecast date, and up to 50 prioritized named forecasts. P1 sites come first; generating stations/power plants and fiber cabinets/huts are emphasized within each priority tier. The prompt requests a concise assessment plus practical before/during/immediately-after/next-hours checks grounded in the supplied evidence; it does not invent site impacts or emergency orders. It requests a complete evidence-grounded brief without a fixed word ceiling; after output-token truncation it retries with compact site/type detail and uses the model's advertised maximum within the remaining context. Full-scope counts, per-type truncation, feed gaps, and site-detail truncation remain explicit. Provider failures or remaining empty output are errors. The brief distinguishes expected conditions from current mapped hazards and states that geometry matches are situational awareness, not proof of damage or facility-specific probability. Forecast-only briefs are allowed when current intersections are absent.

**Export PDF** remains available after generation for the current data scope and opens the browser print dialog. It includes the selected type scope, KPI and per-type summaries, the generated Markdown brief, current exposure charts, selected-day NWS/SPC charts, site callouts, response recommendations, and priority-ranked site detail. The branded cover and optional footer use Application Settings branding. Content paginates naturally; the application shell is removed from print layout. Scope/freshness, geometry, and probability caveats are retained. The brief is invalidated when its selected types, authorized site set, current hazard rows, or selected-day forecast inputs change.

The shared outlook shows up to seven days of NWS point forecasts for the same selected site types and site intersections with SPC Days 1–3. Forecast-text keyword indicators are descriptive only, not a severity score; current NWS alerts remain separate. The selected-day email can also be sent from this tab with `email.send`. **Priority hazard SitRep** (`email.send`) posts the first 50 priority-ordered current mapped intersections in the shared site-type scope to `/email/hazard-sitrep`, including the selected type scope and each site's type/district. The server-built email labels geometry matches as situational awareness, not confirmed facility impact.

## Location matrix

All filtered sites with type, district, priority, and current SPC risk, sorted by risk then priority, with a text filter.

## Weather alerts log

`GET /regional/weather-alerts-log` (15 s), filtered to current messages. Selecting an alert shows its message type, severity and certainty, issued / effective / expires / expected end times, description, and instructions. A failed request or stale feed is stated instead of showing "no alerts".

## Atmos weather

- **Watch list**: NWS event types (a fixed list plus active events) saved per user with `GET` / `POST /regional/weather-prefs`. Edits stay local until saved; **Browser notifications** requests notification permission.
- **Watched alerts**: current NWS features matching the watch list (up to 20 shown).
- **7-day site forecast**: `GET /regional/forecast?lat&lon` (5 min) for a filtered site, defaulting to `LR - Campus`, with a collapsible detailed forecast. Missing/out-of-range coordinates are called out separately; an NWS lookup failure is not presented as a coordinate error.
- **SPC convective outlooks** Day 1–3 on a map, and a Windy.com live radar embed.
