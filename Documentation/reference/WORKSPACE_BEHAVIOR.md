# Workspace Behavior Reference

This reference records the current behavior of the browser workspace for administrators, support staff, and advanced operators. For common tasks, start with the [User Guide](../guides/USER_GUIDE.md). Permission IDs and API names are included here to make access and behavior precise; the server remains the authority for protected actions. See [Permissions](../administration/PERMISSIONS.md) for the full access model.

## Sign in and account recovery

- Sign in with the username/password issued for your account. Sessions are database-backed and scoped to the current browser session.
- Individual accounts are created by email invitation; the invitee sets their password. Display accounts are administrator-created and may have no email.
- Password-reset requests are reviewed by a permitted user administrator. A reset email is sent only after approval and only when the account has a verified recovery address. Display and email-less accounts use administrator-assisted recovery.
- Recovery-email changes are reviewed first and then require mailbox verification. Individual accounts without a verified recovery email see a persistent prompt; display accounts are exempt.
- A `401` means your sign-in has expired, so you must sign in again. A `403` means you are still signed in but do not have permission for that action; ask an administrator to review your access. If you have no page permissions, only Account settings opens.

## Navigation

The sidebar lists the workspace pages granted to your account, including Global Dashboards, Threat Telemetry, Regional Grid, AIOps RCA, Fiber Incident Console, Resource Allocation, Shift Logbook, Reporting & Briefings, Operational Email, Keyword Analysis, and Settings & Admin. Pages can also contain tabs that are separately permissioned.

Select the star beside the page title to add the current page or tab to **Starred** at the top of the sidebar; select it again to remove it. Starred views are saved on your account. To reorder them, open **Starred** and drag a star onto another, or highlight one with the arrow keys and press Alt+↑ or Alt+↓. Press **Ctrl+K** (**⌘K** on a Mac) anywhere to open quick search: type part of a page, tab, or starred view name (for example `grid haz` or `users`), use the arrow keys, and press Enter to go there. It lists only the pages and tabs your account can open.

The status bar at the top shows two health metrics. **Cloud** (if you can see Threat Telemetry's Cloud services tab) counts active cloud provider incidents; hover it for the list, or select it to open Cloud services. **Services** shows how many platform services are healthy (API, database, worker, webhook, and the AIOps live feed if you have AIOps); hover it for each one's status. Its dot takes the worst state: red down, yellow degraded, gray unknown, green OK.

## Page help and tooltips

Select the question-mark button in the top bar, or beside the sign-in form, to open help for the current screen. Choose a page part to read what it does and what it does not do. The list shows only pages, tabs, and actions allowed by your current permissions. Display accounts do not see recovery-email help when that section is unavailable.

Buttons and other controls show a short tooltip when you point to them or move keyboard focus to them. Tooltips explain the control; they do not grant access. The server still checks permissions when you run an action.

## Global Dashboards

Route: `#/`.

### Operational

Shows 24-hour high-threat article, regional-hazard, and cloud-outage counts and active CISA KEVs (remediation due date today or later), then the NOC IFS brief (the rolling shift handoff). **Refresh brief** regenerates it with `reports.generate`; **Audit stack vs 30-day KEVs** (`aiops.rca.run`) opens the security-audit report in a dialog. Below are the Live feed and Pinned intel article lists, followed by CISA KEVs, Cloud outages (both need the matching Threat Telemetry tab grants), and Regional hazards.

Article actions are Pin/Unpin (`threat.articles.pin`) and Boost score +15 (`threat.articles.boost`). RSS scores combine contextual relevance, severity/local impact, evidence strength, feed reliability, and freshness; keyword weights are one input, not a stand-alone priority score. Keep/Dismiss feedback and classifier training have been retired.

### Global Risk

The Global Risk tab shows the calculated Global Cyber, Global Physical, and overall CIS scores and levels. It also shows source completeness, component evidence and adjustments, a 14-day trend, and the Global Threat Brief.

The evidence log groups RSS, CISA, crime, and regional feed health by source type instead of listing every feed. In Manual scoring mode, automatic indicators are labeled as not applied to configured overrides. A `partial` or `unavailable` status means required inputs are missing or stale. Missing data is not shown as zero risk.

The brief is generated daily at 02:00 Central by default. Users with `reports.generate` can regenerate it. Manual runs bypass the completion cache. During and after generation, the panel shows the provider/model, completion calls, provider-reported token totals, and optional reasoning/cached-prompt token counts. It never shows reasoning text. If usage is unavailable, the panel says so.

The brief covers geopolitical reporting, cyber, IT/cloud services, OT/ICS/SCADA, Oil & Gas, electric power, physical crime, and Arkansas/border weather. It considers up to 500 of the latest articles from the prior 24 hours, regardless of the app-assigned article score or status. The crime query covers the prior 24 hours and a 10-mile stored-distance radius, with up to 50 of the newest records. Active weather alerts remain included even when their issue/update time is more than 24 hours old.

The brief uses only supplied records. It does not make recommendations or infer internal exposure. Empty evidence sections are labeled as data limits, not as proof that no activity occurred. The brief does not include the CIS score block or the full KEV catalog. It is not an internal asset assessment.

### Internal Risk

Displays the latest asset-risk assessment and its completeness, hardware/software OSINT matches, score history, and the Internal Asset Risk Brief. Internal scores and source evidence remain in the assessment panels; the narrative brief uses a qualitative posture label and omits the detailed CIS scoring/source-status block. Article evidence must meet the shared priority policy and a relevant version-aware asset match; an external threat without an asset match does not assert internal exposure. Snapshot calculation runs every two hours by default; the manual calculation requires `risk.snapshot.generate`. The asset brief runs every three hours by default and requires `reports.generate` when started manually. If an asset-correlation batch or final LLM synthesis fails, IFC reports the generation error and retains the last successful brief rather than saving incomplete output; check AI settings and LLM endpoint connectivity before retrying.

### Unified Brief

Shows the combined cyber, physical, cloud, weather, crime, and internal-asset brief. The narrative uses qualitative risk-posture labels; raw CIS component scores, scoring settings, and source-sync diagnostics are not included in the saved brief. Every dashboard brief renders as formatted Markdown and is visible to anyone with its tab. Generation is asynchronous; its progress bar polls by generation ID, which is kept in the current browser session across SPA navigation. Broadcasting any saved dashboard brief requires `reports.dispatch` and a ready active sender profile.

The Unified and Global Brief panels have **Export PDF** after a brief is available. It opens the browser's native print dialog; choose **Save as PDF**. Generated report prose is emoji-free. Older saved brief text is cleaned when read and displayed without rewriting the stored value.

Risk-scoring controls are in **Administration > Application settings**, not on the dashboard. See [Operations Reference](../operations/OPERATIONS_REFERENCE.md) for the current automatic schedule.

## Threat Telemetry

Route: `#/threat-telemetry`.

### RSS Triage

Choose Live, Pinned, Low score, or Unscored; filter by category, or search all articles with an optional minimum score. Priority bands are Low 0–39, Watch 40–49, High 50–79, and Critical 80–100. Select an article to see its status, confidence, source tier, factor explanations/evidence, legacy score, boost, BLUF, matched keyword weights, and content; on wide screens this opens beside the list. Pin (`threat.articles.pin`), Boost +15 (`threat.articles.boost`), and Generate BLUF (`ai.functions.trigger`) need their own action grants plus Global Dashboards Operational access. **Fetch feeds** requires `data.sync`.

The category dropdown uses the same labels as the backend categorizer, including `Cloud & IT Infrastructure`, `Physical Security & Crime`, `Severe Weather & Natural Hazards`, and `Data Breach & Privacy`.

### CISA KEV

Shows Known Exploited Vulnerabilities added in the last 30 days: counts of new, due-soon, and past-due entries, a weekly additions chart, and a filterable table. Select a row for the description, required action, and an NVD link. Manual refresh requires the tab grant plus `data.sync`.

### Cloud Services

Review active provider incidents (filter by provider) and incidents resolved in the last 72 hours. Provider status is polled from configured RSS/Atom feeds; scheduled sync runs every eight minutes by default. Only entries with explicit U.S. region/location evidence are retained across all providers; global, non-U.S., and unscoped notices are filtered. Each sync also removes existing out-of-scope rows and exact duplicates. Manual sync requires the same manual-sync action.

The Cloud Services tab also shows U.S.-scoped Microsoft-published incident notices for Outlook/Exchange Online, Teams, SharePoint, OneDrive, and related Microsoft 365 applications. The source is Microsoft's public status feed; entries without U.S. location evidence are omitted. A service with no matching notice is labeled “No active incident reported,” not verified operational. Tenant-specific service health requires Microsoft Graph permissions and is not represented here.

### Perimeter Crime

The Perimeter Crime tab displays incidents from the Little Rock police CAD feed. The system geocodes addresses when possible and marks fallback locations as approximate. It measures incident distance and the perimeter notification threshold from the Little Rock headquarters point, not from each monitored facility.

The page provides a 1–10 mile radius filter, a viewport-responsive map with a geofence and campus boundary, and a matching-height incident list. The list scrolls independently and sorts newest first. Select an incident to zoom the map to it. **Show radar** at the top-right of the map displays the same NWS radar overlay as the AIOps board. Users with the required permission can fetch incidents manually.

## Regional Grid

Route: `#/regional-grid`.

Regional Grid has six tabs: Geospatial, Executive, Hazard Analytics, Location Matrix, Weather Alerts Log, and Atmos Weather.

The local contiguous-US map loads state outlines and counties along the Arkansas border before it loads hazard layers on demand. NWS alert coverage includes Arkansas and a 50-mile strip into Louisiana, Texas, Mississippi, Missouri, Oklahoma, and Tennessee. The Worker checks NWS once per minute. The map shows the last successful feed time and flags stale data or errors.

Active NWS messages automatically leave active views at their CAP `Expires` time or when NWS updates/cancels them. The expected event-ending time is shown separately and does not clear an alert before its CAP expiry.

- On the Geospatial overlay, turn layers on in **Layers and filters** above the map. Use **Show radar** on the map to display radar. **Impacted sites** lists monitored sites that intersect visible layers. Hover over the map for alert and feature details. Filter chips narrow the results by hazard type, facility type, and priority.
- The Executive dashboard summarizes current exposure and adds a seven-day NWS point-forecast outlook for locations the signed-in user can access. Daily cards show peak precipitation chance, the site high/low range, and descriptive forecast-text keyword counts (not severity scores). Expand a day’s site-by-site details for expected conditions, wind, and individual period values. Select a forecast date and optional site types to scope the executive metrics and AI briefing; current hazards are present-time status, while forecast conditions apply only to the selected date. The same outlook appears in Hazard analytics, separately from current site/hazard intersections.
- Both tabs compare stored facility coordinates with SPC convective outlooks for Days 1–3. They report point-in-polygon matches, not buffers or estimated facility impact.
- Days 1–2 show separate tornado, hail, and wind probabilities plus significant-event hatching. Hatching marks at least a 10% probability within 25 miles of an EF2+ tornado, hail of at least 2 inches, or wind gusts of at least 74 mph.
- Day 3 combines severe-weather and significant-event probabilities; it does not separate them by hazard.
- SPC probabilities and site counts provide outlook context, not odds for a specific facility.
- The panel links to official SPC Day 4–8 severe-weather, SPC fire-weather, and WPC rainfall products. These national outlooks are not matched to IFC facilities.
- NWS watches/warnings, active wildfires, and earthquakes are current-event data. The system does not predict earthquakes or wildfires.
- Select a forecast day and optional site types to see charts by site priority for forecast coverage, precipitation probability, and descriptive NWS forecast-text mentions. The Executive tab’s unified AI briefing and PDF follow this selected date and type scope; changing either hides the old briefing until it is regenerated. Users with `reports.generate` can generate the brief, and users with `email.send` can email the selected day from either outlook tab; the server-built email contains the same priority metrics/charts and available SPC outlook context. Temperature ranges are not part of this selected-day email.
- Forecast lookups are cached per coordinate for up to one hour. “Last checked” is when IFC assembled the response, not an NWS model-issuance time; SPC charts show feed freshness and distinguish unavailable data from an empty site match.
- The Executive dashboard can generate a current-exposure plus selected-day AI weather briefing (`reports.generate`) and email an executive SitRep (`email.send`). Current analytics and charts follow the selected forecast site types and active facility filters; the AI separately reports current hazards and metrics for the selected forecast date. Its **Export PDF** becomes enabled after generation for that exact date/type/data scope and includes the briefing, exposure KPIs/charts, and selected-day forecast brief and charts when available. Hazard analytics adds a searchable, filterable, sortable site/hazard table and CSV export with current intersections plus separate selected-day forecast and SPC records. Its priority-ordered AI brief (`reports.generate`) combines current named exposures with selected-day NWS/SPC metrics and site forecasts; it can still run when there are no current intersections. **Export PDF** stays visible and becomes enabled after a brief is generated; it opens the print dialog for a professional report containing the brief, KPI summary, charts, prioritized site details, and data-limit notes; choose **Save as PDF**. Current hazards always use the active authorization/facility-filter scope, not the table's local search or filters; forecast records follow the selected date and forecast site-type scope.
- The Weather alerts log lists current NWS alerts; select one for its full description and instructions.
- WFCA reported perimeters are distinct from FIRMS-derived estimated satellite footprints. Fires at or below one acre are not shown on the map; proximity alerts for those small fires are still sent to sites within one mile. Larger-fire proximity alerts use five miles.
- Atmos Weather keeps a personal watch list of NWS event types (saved when you click **Save watch list**), shows matching active alerts, a selected site's 7-day forecast, SPC Day 1–3 outlooks, and live radar.
- **Sync hazards** appears on the Geospatial, Executive, and Hazard tabs and requires `data.sync`.

The map compiler returns a six-position response consumed by index. See [Architecture](../architecture/ARCHITECTURE.md) before changing map integrations.

## AIOps RCA

Route: `#/aiops-rca`.

The page has **Active board**, **Predictive analytics**, and **Global correlation** tabs, each with its own grant; server-side site-type scope filters locations, alerts, timeline events, and permitted changes. While **Live** is on (header), the board refreshes every ten seconds and root-cause analysis every sixty; switch to **Paused** to hold the view.

The Active board shows carrier fleet events, a summary strip, the site map, the event log, and incidents sorted by priority. The summary counts sites down, unresolved alerts, sites needing dispatch, investigations, dispatched tickets, and sites under maintenance.

**Show radar**, beside **Fullscreen**, displays the same NOAA radar composite as Regional Grid. It refreshes once per minute while shown. **Show warnings** and **Show watches** display current Tornado and Severe Thunderstorm Warning/Watch areas. These settings are saved in your browser and apply to every map, including when the board is paused.

Hover over a site to see its status. Select a site or choose **Manage site** on an incident to open the site dialog. From there, authorized users can mark the site up, change its workflow status, or set/clear maintenance.

For an incident, **Draft ticket** loads an editable ticket using the automatic-ticket generator. **Send ticket** emails it to the configured Remedyforce address and marks the alerts dispatched. **Acknowledge** asks for confirmation before proceeding.

Predictive Analytics runs the 60-day chronic-degradation analysis on demand. Global Correlation generates a multi-domain situation report and requires access to every site type.

### Site health versus workflow

| Display | Meaning |
|---|---|
| Up / Clear (green) | No unresolved alert remains for the site. |
| Down / Action Required (red) | At least one unresolved alert remains without a later workflow label. |
| Needs Dispatch | An operator explicitly marked active alerts for dispatch. |
| Investigating | An authorized operator marked the active incident under investigation. |
| Ticket Dispatched | Current active site alerts are marked dispatched. |
| Under Maintenance | Separate blue outline/annotation with ETR/reason; it does not hide active alert colors or suppress escalation. |

Acknowledgement marks alerts correlated and removes them from the uncorrelated list. It does not resolve an alert. The site remains operationally down while any unresolved alert exists.

**Mark Site Up** resolves every unresolved alert for the site and clears stale Needs Dispatch and Investigating states. It does not clear a maintenance window. Authorized users can clear maintenance from the site dialog even when there is no active incident. Maintenance expires after the ETR date ends in Central time.

Available controls are separately permissioned: RCA analysis, acknowledgement/Mark Site Up, dispatch/ticket email, investigation, and maintenance. An acknowledged alert is not the same as a resolved alert. Root-cause analysis needs `aiops.rca.run`; without it, incidents show their alerts and status but no root cause. The map offsets co-located sites with connector spokes.

## Fiber Incident Console

Route: `#/fiber-incidents`.

Fiber Incident Console requires `page.fiber-incidents`.

Select **Add incident** and complete the wizard. It asks for the start time, A/Z locations and splice IDs, an on-site contact method, optional Network Orders/Circuits, and optional initial staffing groups. Review the details before creating the incident.

Each initial group uses a configured crew type and includes a crew count, one or more roster lead names, and its own primary lead contact. The primary lead name is optional, but the group needs a valid phone number or one email address.

The system saves the incident even if the network database is unavailable. It marks the route pending; it does not infer a route from proximity.

The Active Incidents board shows affected fiber length in miles and kilometers, a full-width map, and one card per incident. Hover over a span to see its name, length, and state.

**Brief** on a card opens that incident's AI brief. Users with `reports.generate` can generate or regenerate it while AI is enabled. Closing an incident also starts AI brief generation in the background.

**AI brief** on a History row opens the latest saved brief and its generation progress. Manual retry/regeneration also requires `reports.generate`.

The **Companies & Crew Types** tab manages reusable company and crew-type names only. Users with `fiber.incidents.manage` can add or edit these names. Lead contacts are entered for each incident group and are not shared across incidents.

The active board refreshes every three seconds. Summary cards show active incidents, unique active-span length in miles and kilometers, measurement completeness, and assigned/dispatched/deployed/incomplete crew counts by company and crew type. A Released group is not counted as deployed or incomplete, even if Work completed was not recorded.

The selected incident rotates every 10 seconds. Select a row or map span to focus the incident and open its details. Each span is colored by its own state: damaged spans are red; a repaired span is yellow while other spans remain damaged; all spans turn green when the entire incident is restored.

Hovering over a cable shows one popup with cable details and every incident affecting it. The popup shows each incident's overall status and the cable's state in that incident. Click the cable to open an incident.

The board map shows cables and incidents. The route-endpoint picker map also shows splices in cyan and handholes in violet. If several splice/handhole points overlap, clicking them lists the points so you can choose one. Restoring a range between two splices restores every span starting at the first splice, up to the second splice. Select overlapping incidents independently from the board rows.

- **Manage response** (`fiber.incidents.manage`): Add configured Network Orders/Circuits from incident details. The system saves selected entries as incident snapshots and excludes duplicate circuits.

  You can also manage response groups, record group milestones, add a source-confirmed connected route, restore a splice-to-splice range, and add timeline notes. Each group needs a valid phone number or one email address; the primary lead name is optional.

  IFC timestamps milestones using server UTC time and displays them in Central time. Milestones must be in time order. **Released** is terminal: it stops deployed/incomplete counting, does not require **Work completed**, and prevents further edits or milestones. Circuit, source-span, company, crew-type, roster, and lead-contact values are saved as history snapshots.

  A newly added damage route appears in the open detail immediately. **Affected spans** can collapse and shows 25 spans per page.
- **Send updates** (`fiber.incidents.communications.send`): create and edit a factual draft, review each company-specific message and recipient group, then send through the shared Operational Email sender. Each company receives only its own circuit details. Partial/failed groups remain in delivery history and only failed groups are retried.
- **Close** (`fiber.incidents.close`): close an incident with all spans restored, or explicitly confirm unresolved work and enter a closure reason. Closure saves the factual close-out and KMZ state, then starts AI brief generation in the background; neither a slow nor failed AI request undoes closure. Closed incidents move to **Incident History**, where **AI brief** opens the latest saved generation. Download a ready KMZ or ask an authorized closer to retry an unavailable/failed artifact.

Configure the SQL Server connection in **Administration → Application Settings**. Enter the server name, IP, instance, optional TCP port/catalog, and SQL login. Save and test the connection.

Then enter the point/cable schema and table names. Discover their columns, map ICM fields, and select optional columns. The application sends only read-only connection and metadata queries; it never writes to the source database. Runtime mapping remains pending until the geometry and endpoint columns are verified.

## Shift Logbook

Route: `#/shift-logbook`.

**Active shift** shows today's log. Add notes with Morning, Afternoon, Evening, or No shift (which takes a date); Ctrl+Enter adds the entry. Identity comes from the signed-in user. If you hold several roles you choose which one to log under; otherwise entries use your role. Users with **View All Shift Log Roles** (`logbook.roles.all`) can read, summarize, and log under any role. **Draft from AIOps** (needs `aiops.rca.run` and the AIOps Active Board or Predictive Analytics tab) appends a line for each active correlated outage. **History** (separate grant) searches a date range, grouped by day, and exports the visible entries as CSV; users with `logbook.roles.all` can also filter by role.

Select an entry to read it in full. Deleting asks for confirmation and soft-deletes it through `is_deleted`; deleted entries no longer appear on the page and the API does not store a deletion reason. Cross-user changes require `logbook.entries.manage`. Summary generation supports current shift/day and trailing-week scopes; end-of-day/week reports include all shifts and skip earlier generated rollups. The **Handoff report** panel adds the report to the log and labels source-only fallback output when LLM batches fail or exceed the five-minute generation budget.

Auto-Draft reads scoped AIOps data and requires both AIOps page access and `aiops.rca.run`.

## Reporting and Briefings

Route: `#/reporting`.

- **Daily Fusion:** pick a date in the archive to read that day's report, generate yesterday's report, or email the selected report.
- **Report builder:** search article titles and summaries, choose which matches to use, describe the objective, and generate. Progress continues if you leave the page, and the finished report stays until you start a new one. Edit the report title, choose a department, then save it to the library or email it. **Export PDF** opens the browser print dialog; choose **Save as PDF**.
- **Shared library:** search saved reports, open one to read it, and delete it. Older report titles and bodies are emoji-cleaned on read; this display cleanup does not rewrite saved database rows.

Generation requires `reports.generate`; report broadcasts require `reports.dispatch`; saving to and deleting from the Shared Library require `reports.library.manage`. Email recipient lists accept comma/semicolon-separated addresses, reject line breaks, and are limited to 20 addresses.

## Operational Email

Route: `#/operational-email`.

The Operational Email page permission allows a user to compose, send, schedule/cancel, and review email. Choose a template, fill in its fields, and review the message before sending or scheduling it. Schedules can be one-time, daily, or weekly in America/Chicago.

Operational event and one-time schedule date/time fields use calendar controls. Recurring schedules use a time picker. Application Timezone is filled automatically and cannot be edited. Planned maintenance windows use `MM/DD/YY HH:MM AM/PM` with the current CST/CDT label. Other date/time fields use that format and include a time-zone suffix only when the template defines one.

**Recipients and BCC**

- BCC is available on every template except After-Hours ONPAGE and Fiber Maintenance.
- After-Hours ONPAGE has To only. Fiber Maintenance sends to company-matched contacts in To and always puts Global From in Cc.
- Administrators can set default Cc recipients for Fiber Maintenance and for Maintenance Start, Maintenance Cancelled, and Maintenance Complete. Senders can edit Cc for each message.
- Fiber Outage and Fiber Outage Resolution show a searchable Fiber-contact BCC picker. Manually entered or selected BCC recipients carry forward to grouped follow-ups and resolutions.
- For Fiber Outage messages, BCC recipients receive circuit/network-order details only for circuits mapped to their Fiber-contact company. Other BCC copies retain the rest of the message without circuit details. This also applies to scheduled sends and linked outage updates/resolutions.
- Without selected circuits, Fiber Outage defaults To to Global From. With circuits, the message goes to each company's mapped Fiber contacts, with Global From in Cc.

The Network Orders/Circuit IDs selector includes only the immediate associations of each explicitly selected circuit; it does not follow associations of auto-included circuits. You can unselect an immediate association or select another circuit explicitly, and the details field remains available for manual entry or pasting configured IDs.

Fiber Outage ONPAGE adds optional free-text Rcount, Maps URL, and Closest Hand Hole fields to the composer and message. It is a one-shot page: send Fiber Outage Follow-up and Resolution from the original Fiber Outage notification, not from the ONPAGE message. Follow-up and Resolution no longer prompt for Current status or Current service status.

Circuit-filtered BCC copies use the configured Global From address in To; the selected BCC contacts remain hidden envelope recipients.

The same company match applies to linked Fiber Maintenance Start/Cancelled/Complete notices: other or unlisted BCC contacts keep the message and MOP information, but receive no circuit/network-order details.

For company-grouped sends and schedules, circuit-free copies are consolidated so each unmatched BCC address receives one copy per occurrence, not one per company.

**Fiber Incident Update** is the shared Operational Email sender template used by the Fiber Incident Console. Create and send it from the incident's update panel so company grouping, exact recipient snapshots, the incident timeline, and retryable delivery outcomes stay linked to that incident.

- **Maintenance Notification** records a ticket title, site/service, and planned-work window. The form includes:
  - Risk: None, Low, Medium, or High.
  - Disruption: Non-Disruptive, Potentially Disruptive, or Disruptive.
  - A required Department performing the change: `IT Network` or `The Network Operations Center`.
  - One optional Expected impact box for operational and departmental effects.

  Maintenance start and expected completion use date/time pickers.
- **Fiber Maintenance Notification** adds an MOP Type dropdown (`Demand`, `Standard`, or `Emergency`), Expected impact, and a searchable Network Orders/Circuit IDs selector.

  Selecting a circuit includes its direct associations only. It does not follow links from those associated circuits. Select other circuits explicitly, or uncheck an immediate association that is not affected.

  Each selected company must have a configured Fiber email contact. The system sends a separate message to each company's mapped contacts. It puts Global From in Cc with any administrator default or sender-entered Cc, and includes only that company's circuits and A/Z locations. Each circuit ID appears on its own line with the paired A-to-Z locations. Contact names and phone numbers are not inserted into the message.

  Scheduled Fiber Maintenance uses the same company split. Subject and message previews show the full selection but are read-only. The system renders each company message from shared template defaults.
- **Outage — Request Technician Dispatch** describes service impact and the requested field response.
- **Fiber Outage** requires the operator to enter the nearest crossroads in Location. Network Orders/Circuit IDs are optional and do not fill Location or A/Z fields. Fiber contact names and phone numbers are not inserted into the message.

  With configured circuits, the system sends one message per company to its mapped Fiber contacts and puts Global From in Cc. A BCC recipient receives circuit details only for circuits mapped to that recipient's company. Other BCC recipients receive the rest of the message without circuit/network-order fields. Scheduled sends use the same company split and BCC rules. Without selected circuits, To defaults to Global From. Fiber Outage does not ask for Estimated restoration or Requested action.

- **Fiber Outage ONPAGE** keeps a manually entered Location and an optional searchable Network Orders/Circuit IDs selector. It sends selected ONPAGE contacts to To, puts Global From in Cc, and limits BCC circuit details by Fiber-contact company.

- **Fiber Outage Follow-up** and **Fiber Outage Resolution** can link to either initial Fiber template. A grouped source appears once in the selector. The system sends one update/resolution for each company whose original message succeeded and keeps that company's recipients and circuit subset. Other BCC recipients receive the rest of the message without circuit/network-order details.
- **After-Hours ONPAGE** provides an urgent acknowledgement/request-for-response format. Choose multiple ONPAGE departments for To or enter To addresses manually; the template has no Cc/Bcc fields. ONPAGE contact selection is shown only on the ONPAGE templates.
- **Morning Report** sends the latest Global Dashboard shift analysis without a date, window, title, or executive summary; report emojis are removed from the message text. The source is refreshed again when a scheduled message is delivered. It supports up to five attachments, 5 MiB each, with a 20 MiB combined limit.
- **Maintenance Start** selects a successfully sent Maintenance Notification or Fiber Maintenance group and carries forward its operational details and recipients. A single source creates one start notice; a group source appears once and fans out one company-scoped start notice to each successfully notified company.
- **Maintenance Complete** links the close-out to a sent Maintenance Notification or Fiber Maintenance group, includes Fiber maintenance details when applicable, retains source BCC recipients, and uses its administrator-configurable, sender-editable default Cc. For Fiber Maintenance sources, the composer carries over Network Orders/Circuit IDs and paired A/Z locations. Selecting one group sends a separate close-out to each successfully notified company.
- **Maintenance Cancelled** links to a successfully sent Maintenance Notification or Fiber Maintenance group, inherits its details and recipients, and requires a cancellation reason. Fiber Network Orders/Circuit IDs and paired A/Z locations carry into the cancellation notice; selecting a group sends one cancellation email per successfully notified company. It retains source BCC and supports administrator-configurable, sender-editable default Cc.

Every message is sent through the SMTP relay configured in **Settings > AI & SMTP**. Messages include an HTML and a plain-text alternative. The HTML version bolds structured Network Orders/Circuit IDs; the plain-text body remains available.

Fiber Maintenance and Fiber Outage with selected circuits use company-specific To recipients and always include Global From in Cc. Fiber Outage and its linked updates/resolutions show circuit details only to BCC recipients whose company matches the circuit. Other BCC recipients receive the rest of the message. ONPAGE contacts appear in To only for After-Hours ONPAGE and Fiber Outage ONPAGE. Fiber contact names and phone numbers are not added to message text. Contact directories load from Settings reference data.

Administrators can edit shared template text and recipient defaults and manage reusable signatures, including the default signature. Senders can select the default, another active signature, or no signature. The system saves a signature snapshot with each sent or scheduled email.

Scheduled messages keep their content and attachments. Morning Report is the only template that refreshes its shift-analysis source at delivery time.

History shows delivery status and message details, including sender profile and hidden BCC recipients. Select a subject to open the full message. Switching to Scheduled or History keeps the unsent draft; choosing a different template starts a new draft.

The page is not part of the default analyst role. Ask an administrator for the `page.operational-email` permission to open it; sending (`email.operational.send`) and scheduling or cancelling (`email.operational.schedule`) are separate permissions, so a user can read history without being able to send.

## Resource Allocation

Route: `#/resources`.

Resource Allocation assigns equipment and field technicians to **fiber sites**. Equipment includes mobile generators, static generators, and replacement equipment. A fiber site is a monitored site whose location type contains "fiber", regardless of case. Other sites do not appear on this page.

Technicians can also be at the home base or marked **Remote**. Remote is a logical location, not a monitored facility or map marker. A Remote tech with Available status remains in the roster and readiness pool.

Each tab—**Allocation board**, **Readiness brief**, **Equipment**, and **Personnel**—requires its own `tab.resources.*` permission and the `Resource Allocation` page permission. The board and record tabs share site, equipment, and tech records, so each of those tabs shows the same records. The Readiness brief tab alone does not show those records. The page refreshes every 30 seconds.

The preparedness strip at the top of the Allocation board shows four figures.

- **Deployable readiness** counts each movable equipment item except Unavailable and counts every technician once, including off-duty technicians. Ready equipment and Available technicians score 100%. Deployed, Maintenance, and Failed equipment score 0%. En route technicians score 50%; Committed and Off-duty technicians score 0%.
- **Overall site readiness** counts every fiber site and permanently installed item once. A Good site scores 100%, Degraded scores 50%, and Down scores 0%. A permanent install scores 100% only when Ready. Deployed, Maintenance, and Failed installs score 0% and degrade their site.
- **Equipment ready** is the percentage of movable equipment that is Ready.
- **Tech readiness** is the weighted tech score as a share of all technicians, including those off duty.

The Site status and Equipment status breakdowns are part of Overall site readiness. There are no separate Fiber sites down or Installs ready cards. Select a figure to see status counts, scoring rules, and the records behind the score.

The server calculates these figures using the same rules as the Readiness brief. Failed movable equipment lowers readiness. Unavailable equipment with an outside custodian remains excluded.

### Allocation board

- **Site status:** each fiber site shows red **Site down**, yellow **Site degraded**, or green **Site good**: the more severe of two things.
  - **Its equipment.** Failed equipment at the site (including equipment a tech carries there), or a permanent install that is Deployed, in Maintenance, or Failed, makes the site at least Degraded. Equipment never makes a site Down.
  - **An allocator's status.** In **Manage site**, choose Site down, Site degraded, or Site good, add an optional **Comment** (for example, degraded because of utility work outside our control even though every item is ready), and select **Save status**. The buttons show the status the site currently has. Equipment changes never clear an allocator's status; choosing Site good clears it. Site good cannot hide equipment that degrades the site: the dialog says which items keep it degraded and why, and disables the milder buttons until that equipment is fixed. While equipment holds the site, **Clear allocator status** removes your own status so the site returns to good once the equipment is fixed.

  The comment shows in the site dialog, the map tooltip, the Site status breakdown, and the Readiness brief. These statuses are separate from AIOps: AIOps alerts never change them, and they never change anything in AIOps.
- **Map:** Shows an Arkansas map with local primary highways and secondary routes. Fiber sites are colored by their current status. An orange ring marks sites with assigned technicians or movable equipment. **Show radar**, **Show warnings**, and **Show watches** beside **Fullscreen** display NOAA radar and current Tornado and Severe Thunderstorm Warning/Watch areas.

  Hover over a site to see its status, technicians, permanent installs, and onsite equipment with their statuses. Click a site to open **Manage site**. The dialog shows the same status, lets an allocator change it, and lists resources at the site. Equipment status actions ask for a reason when the status is not Ready; the reason is saved as the status description. The dialog also provides **Clear site** and **Allocate to this site**.

  The allocation form is locked to the selected site. It closes when an allocation succeeds and stays open when the allocation fails.
- **Roster** (beside the map): every tech with their status and location (including Remote; available first), ready equipment, and deployed equipment, so you can see who and what is free at a glance. With Allocate or Manage Resources, select a tech's status badge to change their status in one step; their location stays the same. Choosing **Off duty** lets you set an optional return date/time in America/Chicago; the roster shows the scheduled return, and the Worker returns the tech to **Available** within one minute after it is reached. Click a Ready or Deployed equipment row to assign it to an on-duty tech; it becomes Deployed and follows that tech. For equipment already with a tech, **Unassign** leaves it at that tech's current fiber site (preserving its status) or returns it Ready to the home base when the tech is not at a monitored site.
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

The **Equipment** and **Personnel** tabs list saved records. Only users with `resources.manage` see add, edit, and delete controls. Site pickers list fiber sites.

Each tab has search and filters. Equipment filters use status, category, and location. Personnel filters use status and location. Rows show status and the time and user of the last change. Personnel rows also show the scheduled return for an `OFF_DUTY` tech. Changes are recorded in audit history; an automatic return is recorded as a system event.

The **home base** is shown at the right of the tab row. It is LR Campus by default; administrators can choose any monitored site in **Administration → Resource Allocation → Resource home base**. Everything listed at the home base then shows that site's name. Beside it, the circled question mark opens **Resource Allocation rules**: how a site's status is decided, where equipment in each status may be, which statuses degrade a site, and every readiness score, read from the rules the server enforces. It is available with the Allocation board, Equipment, or Personnel tab.

- **Equipment** shows each item's status, the reason for it, and where it is: at the home base, at a monitored site, with a tech, or offsite with a named custodian. Equipment at a site can be marked **permanently installed**, which shows in its location. Equipment with a tech shows the tech's current location, including Remote; equipment carried by a Remote tech is not attributed to a fiber site. `Ready` equipment can be anywhere; `Deployed` equipment must be at a site or with a tech; `Maintenance` equipment must be at the home base, offsite, or permanently installed at its site. `Failed` means degraded past recovery and can be anywhere; onsite Failed equipment degrades its site and counts as 0 readiness. `Unavailable` means in custodial ownership and must be offsite with its custodian named; it remains excluded from deployable readiness. A deployed permanent install is in use, counts as 0 installed readiness, and degrades its site. The editor flags a mismatch before saving.
- **Personnel** shows each tech's email, phone, status, location, and number of assigned items. Email and phone are separate fields; at least one is required. Status can be Available, En route, Committed, or Off duty. Location can be the home base, a monitored site, or Remote.

  Location and status are separate. A Remote tech can remain Available, appear in the roster, and be selected for allocation. An `OFF_DUTY` return time is optional and uses America/Chicago. When that time arrives, the Worker returns the tech to Available within one minute. Techs are records, not user accounts.

**Equipment types.** Users with **Manage Resource Allocation Settings** manage the types in **Administration → Resource Allocation → Equipment types**. It starts with Mobile generator, Static generator, and Replacement equipment. **Add type** creates a new one, such as Fuel trailer, which then appears in every type picker and filter, the Equipment ready breakdown, and the readiness brief. Renaming a type keeps every item's type. A type still used by equipment cannot be deleted. In CSV files the `category` column holds the type's key (the name in capitals with `_` between words, for example `FUEL_TRAILER`); an export shows each item's key.

**CSV import and export.** Users with **Manage Resource Allocation Settings** download equipment and techs (and, with the Resource Allocation page and **Manage Resources**, load them) in **Administration → Resource Allocation → Resource Allocation data**. **Export CSV** downloads every record; **Template** downloads a blank file with the import columns; **Import CSV** adds new records and updates existing ones, and never deletes. Rows are matched by the `id` column, or by name when `id` is blank, so you can export, edit in a spreadsheet, and import the file back. Site names are used for monitored-site locations. Personnel columns: `id, name, email, phone, status, site_kind, site, off_duty_until`; `site_kind` may be `CAMPUS`, `SITE`, or `REMOTE` (leave `site` blank for `REMOTE`; a monitored site is named for `SITE`). Older files without `site_kind` infer home base from a blank/`CAMPUS` site and `SITE` from a named site. Equipment columns: `id, name, category, status, status_description, location_kind, site, tech, offsite_custodian, is_permanent`. `off_duty_until` is an optional ISO local date/time in America/Chicago, without a timezone suffix. An empty value clears a scheduled return; omitting the column preserves an existing return when updating an OFF_DUTY tech. If any row is invalid, nothing is imported and the message names the row. Import techs before equipment assigned to them.

Deleting asks for confirmation. Deleting a tech returns their equipment to the home base. Removing a site through a Facility Locations replace import or Danger Zone does the same for equipment and techs at that site, and resets the home base to LR Campus if it was that site. Returned equipment that was `Deployed` goes into `Maintenance`, with a note in its status description to check it before redeploying.

## Keyword Analysis (`#/keyword-analysis`)

Five tabs explain persisted scoring data. **Overview** shows keyword coverage, the article score histogram, the leading categories, and the most-matched keywords. **Keywords** lists every keyword with its weight, matches, and contribution (weight × matches); select one to see its 30-day trend and latest matching articles. **Categories** ranks categories and shows the selected one's top keywords, sources, and recent articles. **Timeline** charts article volume, match rate, and average score per day or week, optionally for one keyword. **Cross-reference** is a heatmap of keyword matches per category. The date range at the top right applies to Overview, Categories, and Timeline; keyword matches and the cross-reference cover all stored articles (articles scoring under 50 are kept 3 days, others 30 days, pinned longer). This page requires the `Keyword Analysis` page permission. Corpus-wide recategorization requires the legacy `ai.functions.trigger` grant and commits changed records in batches.

## Account settings

Route: `#/account`.

Select your name at the bottom of the sidebar. Profile edits your display name, job title, contact info, and default shift and shows your last sign-in. Password changes your password (at least 12 characters; your current password is required). Recovery email (individual accounts) requests an address change for user-administrator approval and resends the verification link. Appearance picks a theme and the clock format (12- or 24-hour), both saved to your account. Select the clock in the top bar to switch formats for the current session; it always shows Central, Eastern, and UTC time. No page permission is needed.

## Administration (`#/admin`)

The sidebar shows Administration to users with `page.admin` and at least one Administration section grant.

Sections are grouped under **Operations** (Facilities & sites, Resource Allocation, Email contacts, Network orders & circuits, Internal assets, RSS sources) and **Platform & access** (AI & integrations, Application settings, Users & roles, Audit Log, Backup & restore, Danger zone). Resource Allocation requires `resources.settings.manage`. The selected section is part of the page link.

Each section has its own tab permission. Changing data also requires the section's administration-area permission, such as `backup.manage` or `settings.email-contacts.manage`. An administrator can grant these permissions to roles. Results appear as notifications in the corner.

Destructive actions require confirmation. Restoring a backup requires typing the staged package ID. Danger Zone actions require typing `CLEAR`. **Clear tables** deletes only the tables you select.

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

Invite an individual by email or create a display account. The directory shows account type, recovery-email state, roles, status, last sign-in, and last activity. A user can hold multiple roles; select them in the Roles multi-select.

Authorized managers can edit profiles, roles, and account types; disable or reactivate accounts; revoke sessions; resend or revoke invitations; and review password-reset or email-change requests.

**New role** opens a wizard. Enter the role name, choose pages, then choose each page's tabs and actions. Add other permissions and site types, then review the summary before creating the role. **Cancel** discards the new role.

Role editors can grant only permissions and site types they hold. Other choices appear disabled. Users with the Delete Roles permission can remove a custom role only when no user is assigned to it and no pending invitation names it. Delegated managers cannot change accounts that hold administrator or user-administration roles. The system also prevents changes that would remove or disable the last active administrator.

### Audit Log

Administrators can view all retained audit events. Other users need `page.admin` and `tab.admin.audit-log`. It records pages and sub-tabs users open, along with audited account, resource, settings, and Operational Email changes. Category chips choose which events load; page views are hidden until you select **Page views**. Pick a user to see only their events. Repeated events by one user (for example, a run of page views) collapse into one row with a count; expand it to see each event. Search loaded events by user, page, tab, or event; **Load older events** pages through the retained history.

### Application Settings

The page groups settings for global URLs/technology/ASN and failed-login alerts, notification destinations and cloud status, risk scoring, and the scheduler.

Application defaults and integration settings require `settings.application.manage`. Risk scoring and scheduler timing use separate grants. Environment values remain active until an administrator saves a database override. A blank destination disables it. **Reset to environment** removes a saved override.

Set the SAP tenant status feed URL under Cloud status. SAP has no public status feed. Until a URL is configured, SAP appears as unknown in the top-bar Services list beside AWS and Azure.

The server checks scheduler edits against their allowed ranges and types. The Worker applies saved changes within 30 seconds. Escalation and encrypted backup cannot be disabled.

Users with `settings.application.manage` can edit **Branding**. Options include organization/application names, separate dark/light logos, a favicon, approved navigation icons and labels, department names, brand colors, and optional PDF cover classification/footer.

Uploads can be PNG, JPEG, WebP, or SVG, up to 512 KiB each. SVG files must contain static, local-only content. The favicon appears in the browser tab and as the clickable top-left mark. Clicking it opens Global Dashboards if the user has access; otherwise it opens the first page they can access, or Account settings if they have no workspace page.

Branding colors do not change themes or risk/status colors. Branding is stored in the application database and included in backups.

In **Settings > AI & SMTP**, choose OpenAI-compatible, Ollama OpenAI-compatible, Ollama native, or vLLM.

For vLLM, **Reasoning / thinking mode** sets the shared mode: provider default, enabled, or disabled. **Reasoning per large brief** saves overrides for Regional Grid weather, Global, Unified, Internal Risk, Resource Readiness, and Infrastructure Stability. Inherit uses the shared mode; Enable or Disable overrides it. These settings apply to Regional Grid executive, selected-day, and hazard narratives. The Weather & Hazard SITREP email is rendered from data and does not use an LLM.

Large briefs request the provider-reported maximum output, limited by the prompt's remaining context. Other workflows may use smaller budgets. If the provider does not report a limit, the output limit is 16,384 tokens.

The connection test uses the selected provider's API format and shared reasoning setting. The saved API key is reused only for the provider that saved it. Changing providers clears the old key unless you enter a replacement.

The API container must be able to reach local model endpoints. In Docker, use a service name or host gateway instead of the API container's own `localhost`.

The SMTP Broadcast panel configures the SMTP relay used for all IFC email. Enable and save it, then use **Send Test Email** to verify it. A blank password field preserves the saved password, and the API never returns it. The Fallback recipient is used only when a send has no explicit recipient.

### Backup & Restore and Danger Zone

Backup and restore require the Backup & Restore tab and `backup.manage`. Danger Zone database actions require **Danger Zone Operations**. Clearing AIOps alerts and timeline events there requires **Clear AIOps Data**.

New encrypted `.nocbackup` packages contain a consistent SQLite snapshot and use fast ZIP compression. The `.env` file is stored separately. Legacy packages with the retired classifier artifact can still be checked, but restore ignores that artifact.

When a user uploads a package, the separate `restore-preparer` container validates it, applies migrations, and invalidates restored sessions. The staged list shows preparation progress. **Restore now** is available only when preparation finishes successfully.

Starting restore shows a site-wide notice, pauses and drains API/Worker/Webhook/WebSocket writers, creates a pre-restore backup, and atomically installs the prepared database. JSON and `.db` tools are legacy partial imports/exports, not full backups. See [Maintenance](../operations/MAINTENANCE.md).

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
