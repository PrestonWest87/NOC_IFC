# NOC Intelligence Fusion Center — User Guide

This guide explains the current browser workspace. Available pages, tabs, site types, and actions depend on your assigned roles; you get everything any of your roles allows. The API enforces those permissions even when a control is visible in a stale browser session. See [Permissions](PERMISSIONS.md) for the exact keys.

## Sign in and account recovery

- Sign in with the username/password issued for your account. Sessions are database-backed and scoped to the current browser session.
- Individual accounts are created by email invitation; the invitee sets their password. Display accounts are administrator-created and may have no email.
- Password-reset requests are reviewed by a permitted user administrator. A reset email is sent only after approval and only when the account has a verified recovery address. Display and email-less accounts use administrator-assisted recovery.
- Recovery-email changes are reviewed first and then require mailbox verification. Individual accounts without a verified recovery email see a persistent prompt; display accounts are exempt.
- A `401` means the session is no longer valid and returns you to sign-in. A `403` means the session is still valid but the specific permission is missing (the message names it); ask a user administrator to update your roles. If you have no roles, only Account settings opens.

## Navigation

The sidebar lists the workspace pages granted to your account, including Global Dashboards, Threat Telemetry, Regional Grid, Threat Hunting & IOCs, AIOps RCA, Fiber Incident Console, Resource Allocation, Shift Logbook, Reporting & Briefings, Operational Email, Keyword Analysis, and Settings & Admin. Pages can also contain tabs that are separately permissioned.

Select the star beside the page title to add the current page or tab to **Starred** at the top of the sidebar; select it again to remove it. Starred views are saved on your account. To reorder them, open **Starred** and drag a star onto another, or highlight one with the arrow keys and press Alt+↑ or Alt+↓. Press **Ctrl+K** (**⌘K** on a Mac) anywhere to open quick search: type part of a page, tab, or starred view name (for example `grid haz` or `users`), use the arrow keys, and press Enter to go there. It lists only the pages and tabs your account can open.

The status bar at the top shows two health metrics. **Cloud** (if you can see Threat Telemetry's Cloud services tab) counts active cloud provider incidents; hover it for the list, or select it to open Cloud services. **Services** shows how many platform services are healthy (API, database, worker, webhook, and the AIOps live feed if you have AIOps); hover it for each one's status. Its dot takes the worst state: red down, yellow degraded, gray unknown, green OK.

## Global Dashboards (`#/`)

### Operational

Shows 24-hour high-threat article, regional-hazard, and cloud-outage counts and active CISA KEVs (remediation due date today or later), then the NOC IFS brief (the rolling shift handoff). **Refresh brief** regenerates it with `reports.generate`; **Audit stack vs 30-day KEVs** (`aiops.rca.run`) opens the security-audit report in a dialog. Below are the Live feed and Pinned intel article lists, followed by CISA KEVs, Cloud outages (both need the matching Threat Telemetry tab grants), and Regional hazards.

Article actions are Pin/Unpin (`threat.articles.pin`) and Boost score +15 (`threat.articles.boost`). RSS scores combine contextual relevance, severity/local impact, evidence strength, feed reliability, and freshness; keyword weights are one input, not a stand-alone priority score. Keep/Dismiss feedback and classifier training have been retired.

### Global Risk

Displays the calculated Global Cyber, Global Physical, and overall CIS scores/levels, source completeness, component evidence and adjustments, a 14-day trend, and the Global Threat Brief. The evidence log summarizes RSS/CISA/crime/regional feed health by source type instead of listing each feed; automatic indicators shown in Manual scoring mode are labeled as not applied to the configured overrides. A `partial` or `unavailable` status identifies missing/stale required inputs; missing data is never displayed as zero risk. The brief is generated daily at 02:00 Central by default and can be regenerated on demand with `reports.generate`. Its executive sections cover geopolitical reporting, cyber, IT/cloud services, OT/ICS/SCADA, Oil & Gas, electric power, physical crime, and Arkansas/border weather. It considers up to 500 latest articles from the prior 24 hours regardless of the app-assigned article score/status. The crime query uses the prior 24 hours and a 10-mile stored-distance radius (up to 50 newest records); active weather alerts are not dropped just because their issue/update time is older than 24 hours. The report uses only supplied records, does not generate recommendations or infer internal exposure, and labels empty evidence sections as data limits rather than proof of no activity. It does not include the CIS score block or enumerate the full KEV catalog; it is not an internal asset assessment.

### Internal Risk

Displays the latest asset-risk assessment and its completeness, hardware/software OSINT matches, score history, and the Internal Asset Risk Brief. Internal scores and source evidence remain in the assessment panels; the narrative brief uses a qualitative posture label and omits the detailed CIS scoring/source-status block. Article evidence must meet the shared priority policy and a relevant version-aware asset match; an external threat without an asset match does not assert internal exposure. Snapshot calculation runs every two hours by default; the manual calculation requires `risk.snapshot.generate`. The asset brief runs every three hours by default and requires `reports.generate` when started manually. If an asset-correlation batch or final LLM synthesis fails, IFC reports the generation error and retains the last successful brief rather than saving incomplete output; check AI settings and LLM endpoint connectivity before retrying.

### Unified Brief

Shows the combined cyber, physical, cloud, weather, crime, and internal-asset brief. The narrative uses qualitative risk-posture labels; raw CIS component scores, scoring settings, and source-sync diagnostics are not included in the saved brief. Every dashboard brief renders as formatted Markdown and is visible to anyone with its tab. Generation is asynchronous; its progress bar polls by generation ID, which is kept in the current browser session across SPA navigation. Broadcasting any saved dashboard brief requires `reports.dispatch` and a ready active sender profile.

Risk-scoring controls are in **Administration > Application settings**, not on the dashboard. See [Operations Reference](OPERATIONS_REFERENCE.md) for the current automatic schedule.

## Threat Telemetry (`#/threat-telemetry`)

### RSS Triage

Choose Live, Pinned, Low score, or Unscored; filter by category, or search all articles with an optional minimum score. Priority bands are Low 0–39, Watch 40–49, High 50–79, and Critical 80–100. Select an article to see its status, confidence, source tier, factor explanations/evidence, legacy score, boost, BLUF, matched keyword weights, IOCs, and content; on wide screens this opens beside the list. Pin (`threat.articles.pin`), Boost +15 (`threat.articles.boost`), and Generate BLUF (`ai.functions.trigger`) need their own action grants plus Global Dashboards Operational access. **Fetch feeds** requires `data.sync`.

The category dropdown uses the same labels as the backend categorizer, including `Cloud & IT Infrastructure`, `Physical Security & Crime`, `Severe Weather & Natural Hazards`, and `Data Breach & Privacy`.

### CISA KEV

Shows Known Exploited Vulnerabilities added in the last 30 days: counts of new, due-soon, and past-due entries, a weekly additions chart, and a filterable table. Select a row for the description, required action, and an NVD link. Manual refresh requires the tab grant plus `data.sync`.

### Cloud Services

Review active provider incidents (filter by provider) and incidents resolved in the last 72 hours. Provider status is polled from configured RSS/Atom feeds; scheduled sync runs every eight minutes by default. Manual sync requires the same manual-sync action.

The Cloud Services tab also shows Microsoft-published incident notices for Outlook/Exchange Online, Teams, SharePoint, OneDrive, and related Microsoft 365 applications. The source is Microsoft's public status feed; a service with no matching notice is labeled “No active incident reported,” not verified operational. Tenant-specific service health requires Microsoft Graph permissions and is not represented here.

### Perimeter Crime

Displays incidents from the Little Rock police CAD feed. Addresses are geocoded when possible and fallback locations are marked approximate. Incident distance and the perimeter notification threshold are measured from the Little Rock headquarters point, not from each monitored facility. The page offers a 1–10 mile radius filter, a viewport-responsive map with the geofence and campus boundary, a matching-height incident list that scrolls independently and is sorted newest first (select an incident to zoom to it on the map), a **Show radar** button (top-right of the map) with the same NWS radar overlay as the AIOps board, and an authorized manual fetch.

## Regional Grid (`#/regional-grid`)

Six tabs provide a geospatial overlay, executive dashboard, deep hazard analytics, location matrix, weather-alert log, and Atmos Weather view. The local contiguous-US map loads state outlines and Arkansas-border county outlines before on-demand hazard layers. NWS alerts include Arkansas and the 50-mile outward strip in Louisiana, Texas, Mississippi, Missouri, Oklahoma, and Tennessee. The worker checks NWS once per minute; the map shows the last successful feed time and flags stale/errors.

Active NWS messages automatically leave active views at their CAP `Expires` time or when NWS updates/cancels them. The expected event-ending time is shown separately and does not clear an alert before its CAP expiry.

- On the Geospatial overlay, switch layers on in the **Layers and filters** panel above the map (radar is the **Show radar** button on the map); the **Impacted sites** list shows each monitored site the visible layers intersect. Hover the map for alert and feature details. Filter chips narrow hazard types, facility types, and priorities.
- The Executive dashboard summarizes current exposure and adds a seven-day NWS point-forecast outlook for all locations the signed-in user can access. Daily cards show peak precipitation chance, the site high/low range, and descriptive forecast-text keyword counts (not severity scores). Expand a day’s site-by-site details for expected conditions, wind, and individual period values. The same outlook appears in Hazard analytics, separately from current site/hazard intersections.
- Both tabs summarize point-in-polygon matches between stored facility coordinates and SPC convective outlooks for Days 1–3; they are not buffer or facility-impact estimates. Days 1–2 show separate tornado, hail, and wind probabilities and significant-event hatch areas. The hatching marks at least a 10% probability within 25 miles for an EF2+ tornado, hail at least 2 inches, or wind gusts at least 74 mph. Day 3 is a combined severe/significant-probability product, not separate peril probabilities. SPC probabilities and site counts are outlook context, not facility-specific odds. The panel links to official SPC Day 4–8 severe-weather, SPC fire-weather, and WPC rainfall products for broader context; those external national outlooks are not geospatially matched to IFC facilities. NWS watches/warnings, active wildfires, and earthquakes remain current-event data; no earthquake or wildfire prediction is inferred.
- Select a forecast day to see charts by site priority for forecast coverage, precipitation probability, and descriptive NWS forecast-text mentions. The Executive tab can generate a day-specific AI brief on demand (`reports.generate`). Users with `email.send` can email the selected day from either outlook tab; the server-built email contains the same priority metrics/charts and available SPC outlook context. Temperature ranges are not part of this selected-day email.
- Forecast lookups are cached per coordinate for up to one hour. “Last checked” is when IFC assembled the response, not an NWS model-issuance time; SPC charts show feed freshness and distinguish unavailable data from an empty site match.
- The Executive dashboard can generate the current-exposure AI weather briefing (`reports.generate`) and email an executive SitRep (`email.send`). Hazard analytics adds a searchable, filterable, sortable site/hazard table with CSV export, a priority-ordered AI operational brief (`reports.generate`) that names affected sites and explains weather/hazard terms, and the priority SitRep email (`email.send`). The AI brief uses the active authorization/facility-filter scope, not the table's local search or filters.
- The Weather alerts log lists current NWS alerts; select one for its full description and instructions.
- WFCA reported perimeters are distinct from FIRMS-derived estimated satellite footprints. Fires at or below one acre are not shown on the map; proximity alerts for those small fires are still sent to sites within one mile. Larger-fire proximity alerts use five miles.
- Atmos Weather keeps a personal watch list of NWS event types (saved when you click **Save watch list**), shows matching active alerts, a selected site's 7-day forecast, SPC Day 1–3 outlooks, and live radar.
- **Sync hazards** appears on the Geospatial, Executive, and Hazard tabs and requires `data.sync`.

The map compiler returns a six-position response consumed by index. See [Architecture](ARCHITECTURE.md) before changing map integrations.

## Threat Hunting & IOCs (`#/threat-hunting`)

### Global IOC matrix

Shows extracted IPs, domains, URLs, hashes, CVEs, MITRE ATT&CK IDs, and other supported indicators from recent articles. Choose a time window, search, or click a type in **Indicator mix** to hide or show it. Select an indicator to see its source articles and open a supported external lookup. **Export CSV** saves the visible rows.

### Deep hunt

Enter a search target and lookback range to search up to 30 stored articles. The page lists the matches and builds a template detection package containing article excerpts, CVE-shaped strings, generic Splunk/Elastic query patterns, and a YARA stub. This package is generated in frontend code; it is not an LLM-authored or validated production detection rule. Review and test any query/rule in the target SIEM before operational use.

### Elastic SIEM

Displays locally cached high-severity Elasticsearch events. The AI triage summary appears above the event table. Manual cache sync requires `data.sync`; AI triage requires the legacy `ai.functions.trigger` grant and sends at most 50 bounded event records.

## AIOps RCA (`#/aiops-rca`)

The page has **Active board**, **Predictive analytics**, and **Global correlation** tabs, each with its own grant; server-side site-type scope filters locations, alerts, timeline events, and permitted changes. While **Live** is on (header), the board refreshes every ten seconds and root-cause analysis every sixty; switch to **Paused** to hold the view.

The Active board shows carrier fleet events, a summary strip (sites down, unresolved alerts, needs dispatch, investigating, tickets dispatched, under maintenance), the site map with the event log, and the incidents, highest priority first. **Show radar** (top-right of the map beside **Fullscreen**, also in fullscreen) overlays the same NOAA radar composite as the Regional Grid and refreshes it every minute while shown; **Show warnings** and **Show watches** beside it draw current Tornado and Severe Thunderstorm Warning and Watch areas. These buttons are remembered in your browser and apply to every map, so they stay set when you change pages, even when the board is paused. Hover a site for its status; select it (or **Manage site** on an incident) to open the site dialog, where you can mark the site up, set its workflow status, or set and clear maintenance. On an incident, **Draft ticket** loads an editable ticket from the same generator automatic tickets use, and **Send ticket** emails it to the configured Remedyforce address and marks the alerts dispatched. **Acknowledge** asks for confirmation first. Predictive analytics runs the 60-day chronic-degradation analysis on demand; Global correlation generates the multi-domain situation report (it needs access to every site type).

### Site health versus workflow

| Display | Meaning |
|---|---|
| Up / Clear (green) | No unresolved alert remains for the site. |
| Down / Action Required (red) | At least one unresolved alert remains without a later workflow label. |
| Needs Dispatch | An operator explicitly marked active alerts for dispatch. |
| Investigating | An authorized operator marked the active incident under investigation. |
| Ticket Dispatched | Current active site alerts are marked dispatched. |
| Under Maintenance | Separate blue outline/annotation with ETR/reason; it does not hide active alert colors or suppress escalation. |

Acknowledgement marks alerts correlated and removes them from the uncorrelated alert list, but it does not resolve their underlying status; the site remains operationally down while unresolved alerts exist. **Mark Site Up** resolves every unresolved alert for the site and clears stale Needs Dispatch/investigating state. It does not clear a maintenance window. Maintenance can be cleared from the site dialog even when no incident is active; expiry clears it after the ETR date ends in Central time.

Available controls are separately permissioned: RCA analysis, acknowledgement/Mark Site Up, dispatch/ticket email, investigation, and maintenance. An acknowledged alert is not the same as a resolved alert. Root-cause analysis needs `aiops.rca.run`; without it, incidents show their alerts and status but no root cause. The map offsets co-located sites with connector spokes.

## Fiber Incident Console (`#/fiber-incidents`)

Fiber Incident Console requires `page.fiber-incidents`. Use **Add incident** to step through a wizard that captures the start time, A/Z locations and splice IDs, an on-site contact method, optional Network Orders/Circuits, and optional initial staffing groups, then review them before creating. Initial groups use configured crew types and each includes a crew count, one or more roster lead names, and its own primary lead contact. A group lead name may be blank, but provide a valid phone number or single email address. The incident is saved even when the network database source is unavailable; its route is marked pending and no route is inferred from proximity.

The Active Incidents board shows how much fiber is affected in miles and kilometers, the full-width map (hover a span for its name, length, and state), and a card per incident. **Brief** on a card opens that incident's AI brief; with Generate Reports (`reports.generate`) you can generate or regenerate it while AI is enabled. Closing an incident also starts AI brief generation automatically in the background. The **AI brief** button on a History row opens the latest saved brief and generation progress; manual retry/regeneration still needs `reports.generate`. The **Companies & Crew Types** tab configures reusable company and crew-type names only. With Manage Fiber Incidents (`fiber.incidents.manage`), add/edit these names; lead contacts are entered on each incident group and are not shared across incidents.

The active board refreshes every 3 seconds. Summary cards show active incidents, unique active-span length (in miles and kilometers), measurement completeness, and assigned/dispatched/deployed/incomplete crew counts with a company/crew-type breakdown. A Released group is no longer deployed or incomplete, even if Work completed was not recorded. The selected incident rotates every 10 seconds; select a row or map span to focus/open the incident details. Each span is colored by its own state: damaged spans are red, a repaired span is yellow while the incident still has damaged spans, and every span turns green once the whole incident is restored. Hovering a cable shows one popup with its details and every incident affecting it (overall status and this span's state); clicking the cable opens the incident. Splices (cyan) and handholes (violet) appear only on the route-endpoint picker map; the board map shows cables and incidents. On the picker, clicking where several splices/handholes overlap lists every point under the cursor so you can choose the exact one. Restoring a range from one splice to another restores every span between them, including the span that starts at the first splice. Overlapping incidents can be selected independently from the board rows.

- **Manage response** (`fiber.incidents.manage`): add or edit a group for a configured crew type, set its crew count, roster lead names, and primary lead contact, record group-level milestones, add an additional source-confirmed connected route, restore a splice-to-splice range, and append timeline notes. Each group needs a valid phone number or single email address; the primary lead name is optional. IFC timestamps each milestone using server UTC time and displays it in Central time; milestones must be nondecreasing. **Released** is terminal, ends deployed/incomplete counting, and does not require **Work completed**. Released groups cannot be edited or advanced. Circuit, source span, company, crew-type, roster, and lead-contact values are snapshotted for history. A newly added damage route immediately updates the open detail; **Affected spans** collapses and shows 25 spans per page to keep long lists bounded.
- **Send updates** (`fiber.incidents.communications.send`): create and edit a factual draft, review each company-specific message and recipient group, then send through the shared Operational Email sender. Each company receives only its own circuit details. Partial/failed groups remain in delivery history and only failed groups are retried.
- **Close** (`fiber.incidents.close`): close an incident with all spans restored, or explicitly confirm unresolved work and enter a closure reason. Closure saves the factual close-out and KMZ state, then starts AI brief generation in the background; neither a slow nor failed AI request undoes closure. Closed incidents move to **Incident History**, where **AI brief** opens the latest saved generation. Download a ready KMZ or ask an authorized closer to retry an unavailable/failed artifact.

Configure the SQL Server connection in Administration → Application Settings with the server name, IP, instance, optional TCP port/catalog, and SQL login. Save and test the connection, then add point/cable schema and table names, discover their columns, map ICM fields, and select optional columns. The app performs only read-only connection and metadata queries; it never writes to the source database. Runtime mapping remains pending until the geometry and endpoint columns are verified.

## Shift Logbook (`#/shift-logbook`)

**Active shift** shows today's log. Add notes with Morning, Afternoon, Evening, or No shift (which takes a date); Ctrl+Enter adds the entry. Identity comes from the signed-in user. If you hold several roles you choose which one to log under; otherwise entries use your role. Users with **View All Shift Log Roles** (`logbook.roles.all`) can read, summarize, and log under any role. **Draft from AIOps** (needs `aiops.rca.run` and the AIOps Active Board or Predictive Analytics tab) appends a line for each active correlated outage. **History** (separate grant) searches a date range, grouped by day, and exports the visible entries as CSV; users with `logbook.roles.all` can also filter by role.

Select an entry to read it in full. Deleting asks for confirmation and soft-deletes it through `is_deleted`; deleted entries no longer appear on the page and the API does not store a deletion reason. Cross-user changes require `logbook.entries.manage`. Summary generation supports current shift/day and trailing-week scopes; end-of-day/week reports include all shifts and skip earlier generated rollups. The **Handoff report** panel adds the report to the log and labels source-only fallback output when LLM batches fail or exceed the five-minute generation budget.

Auto-Draft reads scoped AIOps data and requires both AIOps page access and `aiops.rca.run`.

## Reporting & Briefings (`#/reporting`)

- **Daily Fusion:** pick a date in the archive to read that day's report, generate yesterday's report, or email the selected report.
- **Report builder:** search article titles and summaries, choose which matches to use, describe the objective, and generate. Progress continues if you leave the page, and the finished report stays until you start a new one. Save it to the library or email it.
- **Shared library:** search saved reports, open one to read it, and delete it.

Generation requires `reports.generate`; report broadcasts require `reports.dispatch`; saving to and deleting from the Shared Library require `reports.library.manage`. Email recipient lists accept comma/semicolon-separated addresses, reject line breaks, and are limited to 20 addresses.

## Operational Email (`#/operational-email`)

The Operational Email page uses one page permission for composing, sending, scheduling/cancelling, and reviewing emails. Choose a template, fill in its operational fields, review the message, and then send immediately or schedule once, daily, or weekly in America/Chicago. Operational event and one-time schedule date/time fields use calendar controls; recurring schedules use a time picker. Application Timezone is filled automatically and is not shown as an editable field. Planned maintenance windows use `MM/DD/YY HH:MM AM/PM` with the current CST/CDT label; other date/time fields use that format and append a timezone suffix where their template includes one. BCC is available on all templates except After-Hours ONPAGE, which has To only, and Fiber Maintenance, which routes company contacts to To and always includes Global From in Cc. Administrators can configure Fiber Maintenance's additional default Cc recipients; senders can edit Cc on each composition. Maintenance Start and Maintenance Complete also have administrator-configurable default Cc fields, editable in the composer. The searchable Fiber-contact BCC picker is shown on Fiber Outage and Fiber Outage Resolution; manually entered/selected BCC recipients are retained on grouped follow-ups and resolutions. On Fiber outage messages, a BCC recipient gets circuit/network-order details only for circuits mapped to that contact's Fiber company; other BCC copies keep the rest of the message with circuit details omitted. This also applies to scheduled sends and linked outage updates/resolutions. Fiber Outage without configured circuit selections defaults To to Global From; selected circuits route each company's mapped Fiber contacts to To and Global From to Cc.

The Network Orders/Circuit IDs selector includes only the immediate associations of each explicitly selected circuit; it does not follow associations of auto-included circuits. You can unselect an immediate association or select another circuit explicitly, and the details field remains available for manual entry or pasting configured IDs.

Fiber Outage ONPAGE adds optional free-text Rcount, Maps URL, and Closest Hand Hole fields to the composer and message. It is a one-shot page: send Fiber Outage Follow-up and Resolution from the original Fiber Outage notification, not from the ONPAGE message. Follow-up and Resolution no longer prompt for Current status or Current service status.

Circuit-filtered BCC copies use the configured Global From address in To; the selected BCC contacts remain hidden envelope recipients.

The same company match applies to linked Fiber Maintenance Start/Complete notices: other or unlisted BCC contacts keep the message and MOP information, but receive no circuit/network-order details.

For company-grouped sends and schedules, circuit-free copies are consolidated so each unmatched BCC address receives one copy per occurrence, not one per company.

**Fiber Incident Update** is the shared Operational Email sender template used by the Fiber Incident Console. Create and send it from the incident's update panel so company grouping, exact recipient snapshots, the incident timeline, and retryable delivery outcomes stay linked to that incident.

- **Maintenance Notification** records a ticket title, site/service, planned-work window, Risk (None/Low/Medium/High), Disruption (Non-Disruptive/Potentially Disruptive/Disruptive), a required Department performing the change (`IT Network` or `The Network Operations Center`), and one optional Expected impact box for operational and departmental effects. Maintenance start and expected completion use date/time pickers.
- **Fiber Maintenance Notification** adds an MOP Type dropdown (`Demand`, `Standard`, or `Emergency`), Expected impact, and a searchable multi-select Network Orders/Circuit IDs picker. Selecting a circuit automatically selects its direct associations only; it does not continue down their links. Select additional circuits explicitly or uncheck immediate associations not affected by the work. Each company then gets a separate email to its mapped Fiber contacts, Cc'ing Global From plus any administrator-configured default or sender-entered Cc recipients, with only its circuits and A/Z locations. Contact names and phone numbers are not filled into the message automatically. Each circuit is shown on its own line with its Network Order/Circuit ID and paired A-to-Z locations. Every selected company must have a configured Fiber email contact. Scheduled Fiber Maintenance is split the same way. The subject/message previews show the full selection and are read-only so company-specific emails can be safely rendered from shared template defaults.
- **Outage — Request Technician Dispatch** describes service impact and the requested field response.
- **Fiber Outage** requires the operator-entered nearest crossroads in Location. Network Orders/Circuit IDs are optional and never fill Location or A/Z fields. When configured circuits are selected, one message per company goes to that company's mapped Fiber contacts with Global From on Cc. A BCC contact receives circuit IDs only for circuits mapped to that contact's company; mismatched or unlisted BCC contacts receive the other message details without circuit/network-order fields. Contact names and phone numbers are not filled into the message automatically. Scheduled Fiber Outage uses the same company split and BCC scoping. Without configured circuit selections, To defaults to Global From. It does not ask for Estimated restoration or Requested action. **Fiber Outage ONPAGE** keeps its manual Location and optional searchable Network Orders/Circuit IDs selector, sends selected ONPAGE contacts to To, copies Global From on Cc, and scopes BCC circuit details by Fiber-contact company. **Fiber Outage Follow-up** and **Fiber Outage Resolution** can link to either initial Fiber template. A grouped Fiber Outage source appears once in the source selector and creates one update/resolution per successfully sent company, retaining each company's original recipients and circuit subset; BCC copies for another/unlisted company omit circuit/network-order details but retain the rest of the message.
- **After-Hours ONPAGE** provides an urgent acknowledgement/request-for-response format. Choose multiple ONPAGE departments for To or enter To addresses manually; the template has no Cc/Bcc fields. ONPAGE contact selection is shown only on the ONPAGE templates.
- **Morning Report** sends the latest Global Dashboard shift analysis exactly as stored, without a date, window, title, or executive summary. The source is refreshed again when a scheduled message is delivered. It supports up to five attachments, 5 MiB each, with a 20 MiB combined limit.
- **Maintenance Start** selects a successfully sent Maintenance Notification or Fiber Maintenance group and carries forward its operational details and recipients. A single source creates one start notice; a group source appears once and fans out one company-scoped start notice to each successfully notified company.
- **Maintenance Complete** links the close-out to a sent Maintenance Notification or Fiber Maintenance group, includes Fiber maintenance details when applicable, retains source BCC recipients, and uses its administrator-configurable, sender-editable default Cc. For Fiber Maintenance sources, the composer carries over Network Orders/Circuit IDs and paired A/Z locations. Selecting one group sends a separate close-out to each successfully notified company.

Every message is sent through the SMTP relay configured in Settings > AI & SMTP. Structured Network Orders/Circuit IDs are bold in the HTML alternative; the plain-text message remains available. Fiber Maintenance and selected-circuit Fiber Outage use company-specific To recipients and always include Global From in Cc. Fiber Outage and its linked updates/resolutions scope circuit details per BCC recipient company and preserve the remaining message for mismatched contacts. ONPAGE contacts appear in To only for After-Hours ONPAGE and Fiber Outage ONPAGE. Fiber contact name/phone details are not autofilled into message text. Contact directories load from Settings reference data. Administrators can edit shared template wording/recipient defaults and manage reusable signatures, including an optional default. Senders can choose that default, another active signature, or no signature. Signature content is snapshotted with sent and scheduled emails. Scheduled messages preserve their content and attachments; Morning Report alone refreshes its shift-analysis source at delivery. Delivery status and message details, including sender profile and hidden BCC recipients, are available in History (select a subject to open the full message). Switching to Scheduled or History keeps your unsent draft; changing the template starts a new one.

The page is not part of the default analyst role. Ask an administrator for the `page.operational-email` permission to open it; sending (`email.operational.send`) and scheduling or cancelling (`email.operational.schedule`) are separate permissions, so a role can read history without being able to send.

## Resource Allocation (`#/resources`)

Allocates equipment (mobile generators, static generators, replacement equipment) and field technicians to **fiber sites**: monitored sites whose location type contains "fiber" (any case). Other sites do not appear on this page. Each of the four tabs, **Allocation board**, **Readiness brief**, **Equipment**, and **Personnel**, needs its own `tab.resources.*` grant with the `Resource Allocation` page. The board and both record tabs share the same site, equipment, and tech records, so any one of them shows those records; the Readiness brief tab alone does not. The page refreshes every 30 seconds.

A **preparedness strip** at the top of the Allocation board shows four figures. **Deployable readiness** counts every movable equipment item except Unavailable and every tech (off duty included) once; Ready equipment and Available techs score 100%, Deployed, Maintenance, and Failed equipment score 0%, En route techs score 50%, and Committed and Off-duty techs score 0%. **Overall site readiness** counts every fiber site and permanently installed item once; site status scores 100% when good, 50% when degraded, and 0% when down. A permanent install scores 100% only when Ready; Deployed (in use), Maintenance, and Failed installs score 0% and degrade their site. The other figures are **Equipment ready** (Ready of movable equipment) and **Tech readiness** (weighted tech points as a share of all techs, off duty included). The **Site status** and **Equipment status** breakdowns are part of Overall site readiness; there are no separate Fiber sites down or Installs ready cards. Select a figure for its breakdown, including status counts, what each status scores, and the items behind them. All of these scores are calculated on the server, the same way as for the Readiness brief. Failed movable equipment lowers readiness; Unavailable equipment with an outside custodian remains excluded.

### Allocation board

- **Site status:** each fiber site shows red **Site down**, yellow **Site degraded**, or green **Site good**: the more severe of two things.
  - **Its equipment.** Failed equipment at the site (including equipment a tech carries there), or a permanent install that is Deployed, in Maintenance, or Failed, makes the site at least Degraded. Equipment never makes a site Down.
  - **An allocator's status.** In **Manage site**, choose Site down, Site degraded, or Site good, add an optional **Comment** (for example, degraded because of utility work outside our control even though every item is ready), and select **Save status**. The buttons show the status the site currently has. Equipment changes never clear an allocator's status; choosing Site good clears it. Site good cannot hide equipment that degrades the site: the dialog says which items keep it degraded and why, and disables the milder buttons until that equipment is fixed. While equipment holds the site, **Clear allocator status** removes your own status so the site returns to good once the equipment is fixed.

  The comment shows in the site dialog, the map tooltip, the Site status breakdown, and the Readiness brief. These statuses are separate from AIOps: AIOps alerts never change them, and they never change anything in AIOps.
- **Map:** a zoomed Arkansas map with local primary highways and secondary routes, and fiber sites colored by their single current status. An orange ring marks sites with techs or movable equipment assigned. **Show radar**, **Show warnings**, and **Show watches** (top right, beside **Fullscreen**) overlay the NOAA radar composite and current Tornado and Severe Thunderstorm Warning and Watch areas. Hover a site for its status, techs, permanent installs, and onsite equipment with their statuses; click it to open **Manage site**, which shows that same status and lets allocators change it, lists the resources there with equipment-status actions (any status other than Ready asks for a reason, saved as the status description), and includes **Clear site** and an **Allocate to this site** form. The form is locked to the selected site and closes once the allocation succeeds; it stays open if the allocation fails.
- **Roster** (beside the map): every tech with their status and site (available first), ready equipment, and deployed equipment, so you can see who and what is free at a glance. With Allocate or Manage Resources, select a tech's status badge to change their status in one step; their location stays the same. Click a Ready or Deployed equipment row to assign it to an on-duty tech; it becomes Deployed and follows that tech. For equipment already with a tech, **Unassign** leaves it at that tech's current fiber site (preserving its status) or returns it Ready to the home base if the tech is at base.
- **Active assignments** (below the map, most urgent site first) groups techs and equipment by fiber site, one row each, with a **⋯** menu of actions per row. With `resources.allocate` or `resources.manage`, equipment rows also let you change status while preserving the current location:
  - **Arrived** marks an en-route tech Committed.
  - **Heading back** marks the tech Available immediately. If they carry equipment, choose **leave equipment** (it stays Deployed at the site) or **take equipment** (it stays with the tech); site and equipment locations can be updated separately.
  - **Back at base** moves the tech to the home base; equipment they carry returns as Ready.
  - **Clear site** marks every tech there Available. Equipment left at the site stays Deployed and shows "awaiting pickup" until someone **picks it up** with a tech at the site or **returns it to base**.
  - **Leave at site** drops carried equipment at the site.
  - **Set equipment status** marks onsite equipment Ready, Deployed, or Failed; permanently installed equipment can also be marked Maintenance. Only statuses valid for that item's location are offered, and the change is audited.
  - A site with **Site good** status while resources are still there gets a green border, as a reminder to bring them back. Nothing moves automatically.
  Returned equipment currently comes back as Ready.

### Readiness brief

The **Readiness brief** tab shows an AI-written summary of current readiness: deployable and overall site scores; equipment, weighted tech, site, and permanent-install scores; down and degraded sites and their onsite resources; equipment and tech status; and recommended allocation moves. It is scored with the same rules as the board, and quotes an allocator's comment for a site they set by hand. Users with `reports.generate` select **Regenerate** to write a new one from the current records; it takes as long as the AI model needs, and a progress bar shows while it runs. If generation fails, the previous brief stays. AI must be enabled in Administration → AI & integrations. Review the recommendations before dispatching.

### Equipment and Personnel

The **Equipment** and **Personnel** tabs list the records. Only users with `resources.manage` see the add, edit, and delete controls; site pickers list fiber sites. Each has a search box and filters (equipment by status, category, and location; techs by status and location), status badges, and the time and user of the last change. Every change is also recorded in the audit history.

The **home base** is shown at the right of the tab row. It is LR Campus by default; administrators can choose any monitored site in **Administration → Resource Allocation → Resource home base**. Everything listed at the home base then shows that site's name. Beside it, the circled question mark opens **Resource Allocation rules**: how a site's status is decided, where equipment in each status may be, which statuses degrade a site, and every readiness score, read from the rules the server enforces. It is available with the Allocation board, Equipment, or Personnel tab.

- **Equipment** shows each item's status, the reason for it, and where it is: at the home base, at a monitored site, with a tech, or offsite with a named custodian. Equipment at a site can be marked **permanently installed**, which shows in its location. Equipment with a tech shows the tech's current site, so moving a tech moves their equipment too. `Ready` equipment can be anywhere; `Deployed` equipment must be at a site or with a tech; `Maintenance` equipment must be at the home base, offsite, or permanently installed at its site. `Failed` means degraded past recovery and can be anywhere; onsite Failed equipment degrades its site and counts as 0 readiness. `Unavailable` means in custodial ownership and must be offsite with its custodian named; it remains excluded from deployable readiness. A deployed permanent install is in use, counts as 0 installed readiness, and degrades its site. The editor flags a mismatch before saving.
- **Personnel** shows each tech's email and phone (separate fields; at least one is required), status (Available, On site, En route, Returning, Off duty), where they are working or heading to or from (the home base or a monitored site), and how many items they hold. Techs are records, not user accounts.

**Equipment types.** Users with **Manage Resource Allocation Settings** manage the types in **Administration → Resource Allocation → Equipment types**. It starts with Mobile generator, Static generator, and Replacement equipment. **Add type** creates a new one, such as Fuel trailer, which then appears in every type picker and filter, the Equipment ready breakdown, and the readiness brief. Renaming a type keeps every item's type. A type still used by equipment cannot be deleted. In CSV files the `category` column holds the type's key (the name in capitals with `_` between words, for example `FUEL_TRAILER`); an export shows each item's key.

**CSV import and export.** Users with **Manage Resource Allocation Settings** download equipment and techs (and, with the Resource Allocation page and **Manage Resources**, load them) in **Administration → Resource Allocation → Resource Allocation data**. **Export CSV** downloads every record; **Template** downloads a blank file with the import columns; **Import CSV** adds new records and updates existing ones, and never deletes. Rows are matched by the `id` column, or by name when `id` is blank, so you can export, edit in a spreadsheet, and import the file back. Sites and techs are given by name; a blank site or `CAMPUS` means the home base. Equipment columns: `id, name, category, status, status_description, location_kind, site, tech, offsite_custodian, is_permanent`. Personnel columns: `id, name, email, phone, status, site`. If any row is invalid, nothing is imported and the message names the row. Import techs before equipment assigned to them.

Deleting asks for confirmation. Deleting a tech returns their equipment to the home base. Removing a site through a Facility Locations replace import or Danger Zone does the same for equipment and techs at that site, and resets the home base to LR Campus if it was that site. Returned equipment that was `Deployed` goes into `Maintenance`, with a note in its status description to check it before redeploying.

## Keyword Analysis (`#/keyword-analysis`)

Five tabs explain persisted scoring data. **Overview** shows keyword coverage, the article score histogram, the leading categories, and the most-matched keywords. **Keywords** lists every keyword with its weight, matches, and contribution (weight × matches); select one to see its 30-day trend and latest matching articles. **Categories** ranks categories and shows the selected one's top keywords, sources, and recent articles. **Timeline** charts article volume, match rate, and average score per day or week, optionally for one keyword. **Cross-reference** is a heatmap of keyword matches per category. The date range at the top right applies to Overview, Categories, and Timeline; keyword matches and the cross-reference cover all stored articles (articles scoring under 50 are kept 3 days, others 30 days, pinned longer). This page requires the `Keyword Analysis` page permission. Corpus-wide recategorization requires the legacy `ai.functions.trigger` grant and commits changed records in batches.

## Account settings (`#/account`)

Select your name at the bottom of the sidebar. Profile edits your display name, job title, contact info, and default shift and shows your last sign-in. Password changes your password (at least 12 characters; your current password is required). Recovery email (individual accounts) requests an address change for user-administrator approval and resends the verification link. Appearance picks a theme and the clock format (12- or 24-hour), both saved to your account. Select the clock in the top bar to switch formats for the current session; it always shows Central, Eastern, and UTC time. No page permission is needed.

## Administration (`#/admin`)

Shown in the sidebar to users with the `page.admin` permission and at least one admin section. Sections are grouped under **Operations** (Facilities & sites, Resource Allocation (needs `resources.settings.manage`), Email contacts, Network orders & circuits, Internal assets, RSS sources) and **Platform & access** (AI & integrations, Application settings, Users & roles, Audit Log, Backup & restore, Danger zone); the selected section is part of the page link. The sections use independent tab permissions; data changes require the section's administration-area permission (for example `backup.manage` or `settings.email-contacts.manage`), which an administrator can grant to any role. Results appear as notifications in the corner. Destructive actions ask for confirmation: restoring a backup requires typing the staged package id, and Danger zone actions require typing `CLEAR`. In Danger zone, **Clear tables** deletes only the tables you tick.

### CSV import, export, and templates

Facilities & sites (locations), Resource Allocation (techs and equipment), Email contacts, Network orders & circuits, Internal assets, RSS sources (keywords and feeds), and Application settings (risk scoring and scheduler timing) each have **Export CSV**, **Import CSV**, and **Template**. **Template** downloads a blank file with the right columns; for risk scoring and scheduler timing it lists every setting or job so you only fill in the values to change. An export can be edited in a spreadsheet and imported back. If a row is invalid the import stops and names the row.

In Facilities & sites, **Edit locations** also adds a single site (**Add location**: a name, latitude, and longitude are required) and removes sites with each row's trash button (the undo button keeps the row). Nothing changes until **Save changes**; when sites are removed, saving asks for confirmation first because their contacts are deleted and equipment and techs there return to the home base.

- **Locations** (`name, loc_type, district, priority, lat, lon`): choose Add new only, Update existing, or Replace all, as for JSON files. Sites match by name.
- **Internal assets**: importing replaces the whole software or hardware inventory, so export first to keep a copy.
- **RSS keywords** (`word, weight`) and **feeds** (`url, name, reliability_tier`): new rows are added, an existing word gets the new weight, and an existing URL gets the new name/tier when supplied; an omitted tier preserves the existing value. Nothing is deleted. Unknown tier is neutral until reviewed.
- **Risk scoring** (`setting, value`): filled values are saved together; blank ones keep their saved values.
- **Scheduler timing** (`key, label, schedule_type, every_value, unit, run_at, weekday, enabled`): rows match jobs by key, blank cells keep the current value, and only changed jobs are saved. Times are 24-hour `HH:MM`, Central.

### Email Contacts

The directory has separate Fiber (Name, Company, Email, Phone) and ONPAGE (Department, Email) tables. Each table can be exported to CSV in display order by users with the tab read grant; administrators can also edit, save, or import CSV files. Export headers match the import format. Import defaults to merging/updating matching records; choose Replace all rows to replace that directory with the file.

### Network Orders & Circuits

This tab stores circuit/network-order mappings with A location, Z location, Circuit/Network Order ID, Company, and multi-select Associated Circuit/Network Order IDs. Associate other rows by their circuit ID; links are saved reciprocally. Selecting a circuit in Operational Email automatically includes only its immediate associations; links from auto-included circuits are not followed. Users with the tab read grant can export the ordered records to CSV, including the semicolon-separated associated-ID column; administrators can add, edit, remove, save, or import CSV files. Import defaults to merging by Circuit/Network Order ID; if the associated-ID column is omitted, existing links are preserved during merge. Replace all rows is also available.

### Users & Roles

Invite an individual by email or create a display account separately. The directory shows account type, recovery-email state, roles, status, last sign-in, and last activity. A user can hold several roles; pick them in the Roles multi-select. Authorized managers can edit profile/roles/account type, disable/reactivate accounts, revoke sessions, resend/revoke invitations, and review reset/email-change requests. **New role** opens a step-by-step wizard (name, pages, each page's tabs and actions, other permissions, site types, then a summary to review before creating); Cancel discards it. Role editors can only delegate grants and site types they themselves hold; others are shown disabled. Users with the Delete Roles permission can delete a custom role once nobody is assigned to it and no pending invitation names it; accounts holding administrator or user-administration roles are protected from delegated management, and the last active administrator cannot be removed or disabled.

### Audit Log

Administrators can view all retained audit events. Other users need `page.admin` and `tab.admin.audit-log`. It records pages and sub-tabs users open, along with audited account, resource, settings, and Operational Email changes. Category chips choose which events load; page views are hidden until you select **Page views**. Pick a user to see only their events. Repeated events by one user (for example, a run of page views) collapse into one row with a count; expand it to see each event. Search loaded events by user, page, tab, or event; **Load older events** pages through the retained history.

### Application Settings

The page separates global URL/technology/ASN and failed-login alert settings, notification destinations and Elastic integration settings, risk scoring, and the dynamic scheduler. Application defaults and integration settings use `settings.application.manage`; risk scoring and scheduler timing retain their separate grants. Environment values are fallbacks until a database override is saved. A blank destination disables it, and “Reset to environment” removes saved overrides. Elastic API keys are write-only in the UI. The SAP tenant status feed URL (SAP has no public status feed) is set under Cloud status; until it is set, SAP shows as unknown in the top bar's Services list beside AWS and Azure. Scheduler edits are range/type validated and the worker applies saved revisions within 30 seconds. Escalation and encrypted backup cannot be disabled.

In **Settings > AI & SMTP**, choose OpenAI-compatible, Ollama OpenAI-compatible, Ollama native, or vLLM. The connection test uses the selected provider’s API format. A saved API key is reused only with its saved provider; changing provider clears the old key unless you enter a replacement. Local model endpoints must be reachable from the API container; in Docker, use a service name or host gateway rather than the API container’s own `localhost`.

The SMTP Broadcast panel configures the SMTP relay used for all IFC email. Enable and save it, then use **Send Test Email** to verify it. A blank password field preserves the saved password, and the API never returns it. The Fallback recipient is used only when a send has no explicit recipient.

### Backup & Restore and Danger Zone

Backup and restore need **Backup & Restore** (`backup.manage`) with the Backup & Restore tab. Danger Zone database actions need **Danger Zone Operations**; clearing AIOps alerts and timeline events there needs **Clear AIOps Data** instead. New encrypted `.nocbackup` packages include a consistent SQLite snapshot; legacy packages with an optional retired classifier artifact remain verifiable, but restore ignores that artifact. New packages use fast ZIP compression; `.env` is external. Uploading queues validation/migration and restored-session invalidation in the separate restore-preparer container; the staged list shows preparation progress and enables **Restore now** only when ready. Starting restore displays a site-wide notice, pauses/drains API, Worker, Webhook, and WebSocket writers, creates a pre-restore backup, and atomically installs the prepared database. JSON and `.db` tools are legacy partial imports/exports, not full backups. See [Maintenance](MAINTENANCE.md).

## Realtime behavior and safe interpretation

The authenticated WebSocket sends `dashboard_update` data every ten seconds when clients are connected. Client commands `INVESTIGATING_UPDATE` and `RCA_UPDATE` both require `aiops.tickets.dispatch`; site updates are filtered by each recipient's site scope. Browser notifications may be requested for newly observed CRITICAL/HIGH AIOps alert IDs.

Risk tiers are ordered `GREEN < BLUE < YELLOW < ORANGE < RED`, with display names Low, Guarded, Elevated, High, and Severe. External OSINT/LLM correlations are situational awareness; they are not confirmation of a compromise. Verify relevant findings against internal telemetry and vendor advisories.

## Suggested shift routine

1. Review the Operational Dashboard, recent shift logs, and unresolved AIOps alerts.
2. Confirm the site's unresolved alert count before treating an acknowledgement as recovery.
3. Review current hazards, cloud events, and headquarters-relative local incidents.
4. Use scoped RCA/dispatch/maintenance actions only when authorized.
5. Record actions and handoff state in the logbook.
6. Generate and broadcast briefings only when appropriate permissions and the active sender profile are configured.
