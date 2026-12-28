# DashboardPage.tsx

**Source:** [`web/src/pages/DashboardPage.tsx`](../../../../web/src/pages/DashboardPage.tsx) and [`web/src/pages/dashboard/`](../../../../web/src/pages/dashboard/)

Global Dashboards page at `#/` (page permission `Global Dashboards`).

## Frame

`PageShell` with URL-backed tabs (`?tab=<id>`, via `useTabParam`). Each tab needs its `tab.dashboards.*` grant (UI values `0`–`3` in `utils/permissions.ts`); `system.admin` holders see every tab. With no granted tabs, an empty state asks the user to request access. The Operational tab uses the full page width; the others are contained.

| Tab id | Label | Component | Grant |
|---|---|---|---|
| `operational` | Operational | `dashboard/OperationalTab.tsx` | `tab.dashboards.operational` |
| `global` | Global risk | `dashboard/GlobalRiskTab.tsx` | `tab.dashboards.global-risk` |
| `internal` | Internal risk | `dashboard/InternalRiskTab.tsx` | `tab.dashboards.internal-risk` |
| `brief` | Unified brief | `dashboard/BriefPanel.tsx` (`kind="unified"`) | `tab.dashboards.unified-brief` |

`dashboard/briefs.ts` holds the shared `/dashboard/briefs` query (`["dashboard-briefs"]`, 120 s). The server returns only the briefs the user's tab grants allow.

## Operational

- 24-hour counts from `/dashboard/metrics` (30 s): high-threat RSS, active KEVs, regional hazards, cloud outages. Under each count, a trendline (`MetricSparkline`) from `/dashboard/metric-history?hours=168` (5 min) shows each hour's highest value over the last 7 days: the line in the muted ink with the latest hour in the accent, on a real time axis (unsampled hours stay gaps) with a zero baseline, a crosshair and hour/value tooltip on hover, and an accessible name summarizing the low, high, and latest values. Until two hours are recorded it reads "Collecting trend data…".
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
