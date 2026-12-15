# AiopsRcaPage.tsx

**Source:** [`web/src/pages/AiopsRcaPage.tsx`](../../../../web/src/pages/AiopsRcaPage.tsx) and [`web/src/pages/aiops-rca/`](../../../../web/src/pages/aiops-rca/)

AIOps RCA page at `#/aiops-rca` (page permission `AIOps RCA`): live correlation of SolarWinds alerts with site, carrier, and regional context.

## Frame

`PageShell` (full width) with URL-backed tabs (`?tab=<id>`, via `useTabParam`). Each tab needs its grant; administrators see every tab. With no granted tabs, an empty state asks the user to request access.

| Tab id | Label | Grant | Component |
|---|---|---|---|
| `board` | Active board | `Tab: AIOps RCA -> Active Board` | `aiops-rca/BoardTab.tsx` |
| `patterns` | Predictive analytics | `Tab: AIOps RCA -> Predictive Analytics` | `aiops-rca/AnalysisTabs.tsx` (`PatternsTab`) |
| `global` | Global correlation | `Tab: AIOps RCA -> Global Correlation` | `aiops-rca/AnalysisTabs.tsx` (`GlobalTab`) |

With the Active board grant, the header shows the update state (a pulsing dot while live, the last board refresh in Central time) and a **Live / Paused** switch.

## Data (`aiops-rca/useRcaData.ts`)

| Query | Endpoint | Refresh while live | Enabled |
|---|---|---|---|
| `rca-dashboard` | `GET /rca/dashboard` | 10 s | Active board grant |
| `rca-analyze` | `POST /rca/analyze` | 60 s | `Action: Run RCA Analysis` (which the endpoint requires) and either the Active board tab or a Predictive analytics run |

`useAIOpsWebSocket` also invalidates or patches both keys when the server pushes a refresh.

Sites come from the board's `locations`, limited to the user's `allowed_site_types`. Each site's alert count is its `active_issue_counts` entry (falling back to its mapped alerts). Map status: no unresolved issue is **up**; otherwise **dispatched** (every alert dispatched) beats **investigating** beats **needs dispatch** beats **down / action required**. Maintenance is an annotation (a thick blue outline), never a status color.

Incidents are the sites with analyzed clusters, root causes, or unresolved alerts, sorted by priority tier (P1 first), then name. Root causes are read from the `/rca/analyze` tuple `[cause, score, priority, evidence, blast radius, patient zero, cascade delay]`.

Mutations patch the `rca-dashboard` cache from the completed write, then refetch: `POST /rca/investigate`, `/rca/acknowledge`, `/rca/dispatch`, `/rca/needs-dispatch`, `/rca/resolve-site`, and `/rca/site-maintenance`. Investigating clears itself when a site's alerts drop from some to none. When new alerts arrive after the first load, a browser notification is shown (permission is requested once).

## Active board (`BoardTab`)

- **Fleet events**: a danger notice per carrier fleet outage (five or more sites on one provider), whose individual root causes the fleet event overrides.
- **Summary strip**: sites down, unresolved alerts, needs dispatch (flagged plus new, as one figure), investigating, tickets dispatched, under maintenance.
- **Map** (`siteMap.ts`): one pickable `sites` layer colored by status. Sites with identical coordinates fan out around a shared anchor joined by spokes. Hovering shows a card (status, alert count, dispatch, investigating, maintenance); selecting a site opens the site dialog. A legend sits on the map; the top-right [`MapControls`](../components/MapControls.md) offer the NEXRAD radar overlay and window-fill fullscreen.
- **Event log**: timeline events, newest first, with Central times.
- **Incidents** (`IncidentCard`): priority, site, status and maintenance badges, alert count, root cause (or a note when the user cannot run analysis), patient zero, blast radius, who acknowledged and who dispatched, and the maintenance ETR and reason. Actions, each with its grant:
  - **Ticket dispatched** checkbox (`Action: Dispatch RCA Tickets`): `POST /rca/dispatch` for the incident's alerts.
  - **Draft ticket** (`Action: Dispatch RCA Tickets`): fetches the draft from `POST /rca/generate-ticket` (the generator automatic tickets use), shows it in an editable text area, and **Send ticket** posts `/rca/send-ticket` to the configured Remedyforce ticket address and marks the alerts dispatched. Results appear as toasts.
  - **Manage site**: opens the site dialog.
  - **Acknowledge** (`Action: Acknowledge RCA Alerts`): asks for confirmation, then acknowledges the incident's alerts and clears it from the board. Acknowledging does not resolve alerts.

## Site dialog (`SiteDialog`)

Opened from the map or an incident. Shows operational health and, with `Action: Acknowledge RCA Alerts`, **Mark up · resolve N alerts** (`POST /rca/resolve-site`). Workflow status options: down / action required, investigating, needs dispatch, and ticket dispatched (`Action: Dispatch RCA Tickets`, active alerts required), and under maintenance with ETR date and notes (`Action: Manage Site Maintenance`). **Save changes** applies the writes one at a time: investigating, maintenance, dispatch (not for maintenance), then needs-dispatch. **Clear maintenance** removes maintenance with its ETR and reason. The last status change and its author are shown; errors appear in the dialog.

## Predictive analytics (`PatternsTab`)

**Run deep analysis** (`Action: Run RCA Analysis`) loads `/rca/analyze` and shows its 60-day chronic insights: top offending nodes (node, device type, site, incidents), infrastructure hotspots (site, incidents), and the AI predictive maintenance forecast as Markdown. Without history, it says no patterns were found.

## Global correlation (`GlobalTab`)

**Run global correlation** (`Action: Generate Reports`) fetches `GET /rca/sitrep` and renders the situation report as Markdown. The server requires access to every site type and answers 403 otherwise; the error is shown in the panel. There is no broadcast action: the previous **Broadcast SitRep** button posted an empty dispatch and reported success without sending anything, so it was removed.
