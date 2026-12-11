# ThreatHuntingPage.tsx

**Source:** [`web/src/pages/ThreatHuntingPage.tsx`](../../../../web/src/pages/ThreatHuntingPage.tsx) and [`web/src/pages/threat-hunting/`](../../../../web/src/pages/threat-hunting/)

Threat Hunting & IOCs page at `#/threat-hunting` (page permission `Threat Hunting & IOCs`).

## Frame

`PageShell` with URL-backed tabs (`?tab=<id>`, via `useTabParam`). Tabs and grants come from `THREAT_HUNTING_TABS` in `utils/pageTabs.ts`; administrators see every tab. With no granted tabs, an empty state asks the user to request access. `Layout` audits each opened tab with its exact permission key.

| Tab id | Label | Component | Grant |
|---|---|---|---|
| `ioc` | Global IOC matrix | `threat-hunting/IocTab.tsx` | `Tab: Threat Hunting -> Global IOC Matrix` |
| `hunt` | Deep hunt | `threat-hunting/HuntTab.tsx` | `Tab: Threat Hunting -> Deep Hunt Builder` |
| `siem` | Elastic SIEM | `threat-hunting/SiemTab.tsx` | `Tab: Reporting -> Elastic SIEM Report` |

## Global IOC matrix

- `GET /hunting/iocs?days_back=<3|7|14|30>` (2 min; the previous window stays visible while the next loads). CVE rows arrive grouped with their source articles (`sources`, `article_count`).
- Toolbar: text search across indicator, context, and source titles; time window; refresh; CSV export of the visible rows. Exported cells starting with `=`, `+`, `-`, `@`, tab, or CR get a leading `'` (`csvSafe` from `utils/csv.ts`), because indicator text comes from external articles.
- **Indicator mix** counts indicators per type; clicking a type shows or hides it. Every type starts visible.
- Selecting a row opens the detail panel: indicator, detection time, context, source article links (http/https only, `safeUrl`), and an external pivot (VirusTotal for hashes and domains, Shodan for IPv4, NVD for CVEs, MITRE ATT&CK for techniques).
- `Context` arrives as plain text: the API normalizes stored HTML snippets with `IocContextText`, and React renders it as text.
- `Detected` is already Central wall-clock time from the API (`yyyy-MM-dd HH:mm:ss`); `formatDetected` displays it without another time-zone conversion.

## Deep hunt

`GET /hunting/search-articles?target=&days_back=<7–30>` searches stored article titles, summaries, and full content (quoted phrases are exact; other terms are OR'ed) and returns at most 30 matches. `buildDetectionPackage` (`threat-hunting/detectionPackage.ts`) then assembles a Markdown template in the browser from the matches: report excerpts, CVE-shaped strings, sources, starter SPL and KQL queries, and a YARA stub. It does not call a model or validate the rules; the panel says so and offers **Copy Markdown**.

## Elastic SIEM

- `GET /hunting/elastic-events?hours_back=24&page=1&page_size=100` (2 min): locally cached high-severity events, with total count, unique source IPs, and critical/high share.
- **Sync from Elastic** (`Action: Manually Sync Data`): `POST /hunting/sync-elastic-cache?hours_back=24`; failures arrive as HTTP 502/503 and show as error toasts. When `GET /hunting/elastic-status` reports `configured: false`, the button is disabled and an empty event list shows "Elasticsearch is not set up".
- **AI triage** (`Action: Trigger AI Functions`): `POST /hunting/generate-siem-triage` with the 50 most recent events; the summary renders as Markdown.
