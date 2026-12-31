# DashboardPage.tsx

**Source:** [`web/src/pages/DashboardPage.tsx`](../../../../web/src/pages/DashboardPage.tsx) and [`web/src/pages/dashboard/`](../../../../web/src/pages/dashboard/). The grouped files include `MetricSparkline.tsx`.

Global Dashboards page at `#/` (page permission `Global Dashboards`).

## Frame

`PageShell` with URL-backed tabs (`?tab=<id>`, via `useTabParam`). Each tab needs its `tab.dashboards.*` grant (UI values `0`–`3` in `utils/permissions.ts`); `system.admin` holders see every tab. With no granted tabs, an empty state asks the user to request access. The Operational tab uses the full page width; the others are contained.

| Tab id | Label | Component | Grant |
|---|---|---|---|
| `operational` | Operational | `dashboard/OperationalTab.tsx` | `tab.dashboards.operational` |
| `infrastructure` | Infrastructure | `dashboard/InfrastructureTab.tsx` | `tab.dashboards.infrastructure` |
| `global` | Global risk | `dashboard/GlobalRiskTab.tsx` | `tab.dashboards.global-risk` |
| `internal` | Internal risk | `dashboard/InternalRiskTab.tsx` | `tab.dashboards.internal-risk` |
| `brief` | Unified brief | `dashboard/BriefPanel.tsx` (`kind="unified"`) | `tab.dashboards.unified-brief` |

`dashboard/briefs.ts` holds the shared `/dashboard/briefs` query (`["dashboard-briefs"]`, 120 s). The server returns only the briefs the user's tab grants allow.

## Operational

- 24-hour counts from `/dashboard/metrics` (30 s): high-threat RSS, active KEVs, regional hazards, and cloud outages.
  - Under each count, `MetricSparkline` uses `/dashboard/metric-history?hours=168` (5 min) to show each hour's highest value over the last seven days.
  - The chart uses a real time axis, a zero baseline, and gaps for unsampled hours. The line uses muted ink; the latest hour uses the accent color. Hover shows a crosshair and an hour/value tooltip. The accessible name summarizes low, high, and latest values.
  - Until two hours are recorded, it says "Collecting trend data…".
  - Other pages can use `period`, `formatTime`, and `yDomain` for non-hourly series. Defaults preserve the behavior described above.
- **NOC IFS brief**: the rolling shift-handoff summary (Markdown). **Refresh brief** posts `/dashboard/generate-rolling-summary` (`reports.generate`) and refreshes the briefs query. **Audit stack vs 30-day KEVs** posts `/rca/sitrep` `{action: "security_audit"}` (`aiops.rca.run` plus the `AIOps RCA` page and `tab.aiops-rca.correlation`, which that route checks; all-site-type access) and shows the returned report in a dialog.
- **Live feed** (`/dashboard/live-articles`, 15 s) and **Pinned intel** (`/dashboard/pinned-articles`, 30 s). Pin/unpin needs `threat.articles.pin`; **Boost score +15** needs `threat.articles.boost`. Both refresh the two article lists.
- **CISA KEVs** (`/threat/cves?limit=15`, 300 s) and **Cloud outages** (`/threat/cloud-outages?active_only=true`, 120 s) appear only with `Threat Telemetry` page access plus `tab.threat-telemetry.cisa-kev` / `-> Cloud Services`. **Regional hazards** (`/dashboard/hazards?limit=15`, 120 s) always shows.

## Global risk

- Posture strip: unified CIS level from `/dashboard/executive-intel` (60 s), with cyber and physical severity shown signed (`+1`, a tooltip names the −8 to +8 scale) and levels. **CIS levels** opens the legend (formula, scale, and score ranges, defined in `dashboard/risk.ts`).
- **CIS alert trend**: `/dashboard/threat-trends?days=14` (120 s), cyber and physical daily points (`dashboard/TrendChart.tsx`, theme-colored Recharts).
- **Signals by domain**: level bars for cyber, physical, and unified.
- **Physical & perimeter** (brief plus up to five grid-relevant incidents) and **Cyber & SCADA** (brief plus evidence log).
- **Global threat brief** (`BriefPanel kind="global"`).

## Internal risk

- `/dashboard/internal-risk` (300 s). When the status is `empty` and the user has `risk.snapshot.generate`, the page posts `/dashboard/generate-internal-risk` once per visit; **Recalculate** does the same on demand.
- Posture strip with level, score, asset count, OSINT correlations, and critical hits.
- **Risk score history**: `/dashboard/internal-risk/history?days=28`.
- **Hardware assets** and **At-risk software** tables. `toRows` accepts an array, a JSON string, a `{data|rows|items}` wrapper, or pandas "dict" orientation; columns match keys case- and separator-insensitively. Rows with OSINT matches are highlighted.
- **Internal asset risk brief** (`BriefPanel kind="internal"`).

## BriefPanel


`BriefPanel` is shared: Resource Allocation's Readiness brief tab uses `kind="readiness"`. Each kind names its start and status endpoints, its sessionStorage key, and the query to refetch on completion (`refresh`); the broadcast form appears only when a `broadcastEndpoint` is given.
Shared by the global, internal, and unified briefs.

- **Regenerate** (`reports.generate`) posts the kind's `generate-*-brief` endpoint and stores the returned `generation_id` in `sessionStorage` (`global_brief_gen_id`, `internal_brief_gen_id`, `brief_gen_id`). The panel polls the matching `*-generation-status` endpoint every 2 seconds by default (Global Brief every second), shows message/percent and item counts during map stages, and resumes polling after SPA navigation. On `complete` it refreshes the briefs query; on `error` it shows the failure; `status: "unknown"` or a request error stops polling. Global Brief regeneration bypasses the LLM response cache and displays the last run's provider/model and provider-reported token counts, including optional reasoning-token counts; it does not display reasoning text.
- Content renders through `MarkdownContent` with its generation time in Central. Report prose is emoji-stripped for display; API reads also clean any older stored brief content without rewriting the database.
- Unified and Global briefs show **Export PDF** when content exists. `ReportPrintDocument` builds the branded cover, metadata, Markdown body, and optional footer in a portal; `printReport` invokes the browser-native print dialog and users choose **Save as PDF**.
- The broadcast form (comma-separated recipients) appears only with `reports.dispatch` and posts `/email/broadcast-global-brief`, `/email/broadcast-internal-brief`, or `/email/broadcast-brief`.

All results and failures are reported with toasts.

## Infrastructure

Stability for Statewide Fiber (SWF), Generation & Transmission (G&T), Data Center, and Network Backbone from the imported SolarWinds "Stability over last 24 Hours" report. Metric names, the bands, and the detail columns are in `dashboard/infrastructure.ts`.

- `GET /dashboard/infrastructure-stability` (60 s).
- **Gauge strip**: one tile per metric, like the Operational stat strip. Each has a semicircle gauge (red below 80%, yellow 80–95%, green 95% and above). The band holding the value is drawn at full strength and the others dimmed, so a stable metric does not read as mostly red. A needle points at the average availability for the 24 hours ending at the metric's newest imported hour. Below the gauge are the value in its band's color (two decimals; the API values are unrounded), the level badge, and that hour in Central time with the number of reporting devices. A metric with nothing imported in 30 days shows "No data".
- **Daily trends** panel: Shows one table row per metric for Stability, Avg response time (ms), Packet loss, and Percent down.
  - Each cell shows the 24-hour value and a daily `MetricSparkline` for the last 7, 14, or 30 days. The panel has a range selector. A dash means the source report has no such column; only G&T and Data Center have the three detail columns.
  - Sparklines show a day tooltip with two decimals. The y-axis fits the plotted range with 15% padding; a flat series sits mid-height so small changes remain visible.
  - Each day is plotted at noon UTC so its Central date is correct.
- **Lowest-availability devices** panel: Shows the `lowest` devices for each metric, up to 10 per area, with availability below 100% in the 24-hour window. It sorts by metric, then lowest availability first.
  - Each row shows area, node, interface, description, AIOps site (or Unmapped), 24-hour availability and its band color, hours reported, the lowest hour's value and Central time, and packet loss.
- **Planned changes** panel: Reads `GET /dashboard/infrastructure-changes` every 60 seconds and displays the imported Helix calendar.
  - `openChanges` in `dashboard/infrastructure.ts` excludes Closed and Cancelled changes from the table, counts, badges, and PDF. The AI brief excludes only Cancelled changes.
  - Each row shows Display ID, Summary, the Central-time window from `changeWindow`, Status, and a risk badge. `CHANGE_RISK_BANDS` maps levels 1–2 to Low, 3 to Medium, and 4–5 to High.
  - The list sorts highest risk first and scrolls after 420 px. The header shows the count, import time, and a badge for each risk band.
- **Intrusive MOPs** panel (`dashboard/MopsPanel.tsx`): Reads `GET /dashboard/infrastructure-mops` every 60 seconds. `MOPS_QUERY` in `dashboard/infrastructure.ts` is shared with the brief panel.
  - The table sorts newest date first. It shows date, level badge from `MOP_LEVEL_TONE`, work orders, summary, description, and who added the MOP. It scrolls after 420 px and shows a badge for each level.
  - With `reports.infrastructure.import`, **Add MOP** opens a form for work orders, level, Central date (today by default), summary, and description. All fields are required. Server errors appear in the dialog. The form posts to `POST /dashboard/infrastructure-mops`. Each row has a delete button that confirms before `DELETE /dashboard/infrastructure-mops/{id}`.
  - With both `reports.infrastructure.import` and `page.operational-email`, **Suggested from Fiber Maintenance Notifications** appears above the table. It reads `GET /dashboard/infrastructure-mops/suggestions` every five minutes and shows each draft's date, level, summary, and sent/scheduled time.
  - **Review & add** opens the same form prefilled with the draft. It posts with `source_email_id`; the suggestion then disappears. Generate brief is enabled when MOPs exist.
- **AI stability brief** panel:
  - **Generate brief** requires `reports.generate`. It is disabled when AI is off or no data is imported. It starts `POST /dashboard/infrastructure-stability/brief` and polls `GET /dashboard/infrastructure-stability/brief-status`.
  - Generation runs in the background, like the Global Brief. It reports gathering/preparing/map/reduce/synthesis stages, live record counts, provider call/token counts, optional reasoning/cached-token counts, model, and cache-bypass state.
  - The Markdown brief includes Likely Contributors from AIOps alerts, Fiber incidents, weather, and Operational Emails the user can view. Shift logs the user can view only corroborate those records; the brief never shows them.
  - The brief is not saved to the database or browser session storage. Its result stays in the open panel. An in-progress generation ID is retained so polling can resume after navigation.
  - The server returns progress/results only to the starting user while that user has the same current access scope.
  - **Export PDF** prints `dashboard/InfrastructureBriefPrintDocument.tsx` through `regional-grid/printRegionalReport.ts`. It uses the Regional Grid report template (`.regional-brief-print` and `hazard-print-*` in `styles/index.css`).
  - The PDF has a cover, preparation time and latest reported hour, one gauge per area (`dashboard/StabilityGauge.tsx`, shared with the tab), AI assessment, 24-hour table, all planned changes sorted by risk, daily averages, and an interpretation footer.
  - Generate brief is enabled when stability data, change requests, or MOPs exist.
- **Import stability report** and **Import Helix calendar** (`reports.infrastructure.import`): one `ImportButton` each. The first picks an `.xlsx` (at most 20 MB) for `POST /dashboard/infrastructure-stability/import`; the second a `.csv` (at most 2 MB) for `POST /dashboard/infrastructure-changes/import`, which replaces the stored calendar. Sizes are checked before upload; the file is posted as multipart `file`. Success toasts the counts and refreshes that query; the server's 422 `detail` is shown on failure.
