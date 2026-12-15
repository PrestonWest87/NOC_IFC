# ThreatTelemetryPage.tsx

**Source:** [`web/src/pages/ThreatTelemetryPage.tsx`](../../../../web/src/pages/ThreatTelemetryPage.tsx) and [`web/src/pages/threat-telemetry/`](../../../../web/src/pages/threat-telemetry/)

Threat Telemetry page at `#/threat-telemetry` (page permission `Threat Telemetry`).

## Frame

`PageShell` with URL-backed tabs (`?tab=<id>`, via `useTabParam`). Each tab needs its `Tab: Threat Telemetry -> ...` grant (grant ids `0`–`3` in `utils/permissions.ts`); administrators see every tab. With no granted tabs, an empty state asks the user to request access. Only the active tab mounts, so only its queries run.

| Tab id | Label | Component | Grant |
|---|---|---|---|
| `rss` | RSS triage | `threat-telemetry/RssTab.tsx` | `Tab: Threat Telemetry -> RSS Triage` |
| `kev` | CISA KEV | `threat-telemetry/KevTab.tsx` | `Tab: Threat Telemetry -> CISA KEV` |
| `cloud` | Cloud services | `threat-telemetry/CloudTab.tsx` | `Tab: Threat Telemetry -> Cloud Services` |
| `crime` | Perimeter crime | `threat-telemetry/CrimeTab.tsx` | `Tab: Threat Telemetry -> Perimeter Crime` |

## Manual sync

Every tab's sync button needs `Action: Manually Sync Data` and uses `useSourceSync` (`threat-telemetry/sync.ts`). The endpoints (`/threat/fetch-feeds`, `/threat/sync-cisa-kev`, `/threat/sync-cloud-status`, `/threat/fetch-crime-data`) answer HTTP 200 with `status: "error"` on failure, so the response body decides success. Success refreshes the tab's queries, shows a toast, and disables the button for 60 seconds; failure shows the server message.

## RSS triage

Shared types live in `threat-telemetry/types.ts`: the `Article` row from `/threat/articles`, `ArticleActions` (`canPin`, `canBoost`, `canBluf`; the endpoints are on the dashboard controller, so each also needs the Global Dashboards page and `Tab: Dashboards -> Operational`), and `truncate(text, max = 300)`, which cuts feed text with a trailing "...".

- Filters: search (debounced 350 ms; a non-empty term switches to the `search` feed and shows a minimum-score field), category, and the Live / Pinned / Low score feed. `GET /threat/articles` with `category`, `page`, `page_size` (20 live and search, 10 pinned and low), `cat_filter`, `search_term`, `min_score`; refreshed every minute, keeping the previous page visible while the next loads. The page number belongs to the current filter combination, so a filter change returns to page 1.
- Selecting an article opens `ArticleDetail` (`GET /threat/articles/{id}`): BLUF (rendered as Markdown with `MarkdownContent`; list previews here and on the dashboard show it as plain text via `markdownPlainText`), score bar, matched keyword weights, IOC table, and the first 300 characters of full content or summary (longer text ends in "..."; list summaries are cut the same way). At `xl` it sits in a sticky panel beside the list; below `xl` it opens inline under the article.
- Actions: Pin/Unpin (`Action: Pin Articles`), Boost +15 (`Action: Boost Threat Score`), Generate BLUF (`Action: Trigger AI Functions`, only when the article has none). These endpoints live on the dashboard API, so each also requires `Global Dashboards` page access and `Tab: Dashboards -> Operational`; the buttons are hidden without them. Actions refresh this page's lists and the dashboard's live and pinned lists.

## CISA KEV

- `GET /threat/cves?limit=200&days_back=30` (5 min).
- Summary counts: added in 30 days, added in 7 days, due within 7 days, and past due (federal due dates compared with today in Central Time).
- Table with a local CVE / vendor / product / name filter. A row expands to the description, required action, and an NVD link. Due dates show days remaining (warning within 7 days) or days overdue (danger).
- **New KEVs by week**: additions in five 7-day buckets ending today, from the loaded list.

## Cloud services

- **Microsoft 365 service health** (`GET /threat/microsoft-365-status`, 2 min): per-service status with active incident links, feed status, last successful poll, latest poll error, and a note that public notices do not verify tenant connectivity.
- **Active provider incidents** (`GET /threat/cloud-outages?active_only=true`, 2 min) with a provider filter. Provider maintenance (`is_maintenance`) is left out of this list and every incident count. Titles and descriptions arrive as plain text (the API cleans feed HTML with `FeedText`, as Threat Hunting does for IOC contexts) and React renders them as text; incident links are shown only for http(s) URLs (`safeUrl`). The dashboard's Cloud outages list uses the same `safeUrl` check.
- **Provider maintenance**: from the same query, Ongoing (`maintenance_status: in_progress`) and Planned (`planned`) groups, soonest window first, each row showing its window in Central time or "Window not stated in the notice".
- **Resolved incidents** (collapsed): `GET /threat/cloud-outages?active_only=false&days_back=3`, filtered to resolved non-maintenance items, matching the "last 72 hours" label.

## Perimeter crime

- `GET /threat/crime-incidents?hours_back=168&max_distance=<radius>` (3 min) for a 1, 3, 5, or 10 mile radius around the Little Rock headquarters point.
- Map (`ConusMap` in `MapContainer`): local Arkansas primary/secondary roads, geofence circle, campus boundary, HQ marker, and incidents colored by category group (violent, property, disorder, other; legend below). Its height and the incident panel respond to viewport height, with the incident list scrolling independently. The camera zooms to fit the geofence, and selecting an incident (map click or list) flies to it through `ConusMap`'s `focus` prop (no closer than zoom 13, keeping streets around it in view) and opens a MapLibre `Popup` with its category, title, time, and distance from HQ; closing the popup clears the selection.
- **Refresh crime data** (tooltip names LRPD, the Little Rock Police Department source) calls `/threat/fetch-crime-data`.
- Incident list sorted newest first (ties by distance), with category, severity, time, and a note when an incident has no coordinates. Selecting a row continues to fly the map to that incident; hovering a map marker shows its title, category, distance, and time.
