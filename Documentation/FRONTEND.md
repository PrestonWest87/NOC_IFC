# Frontend Architecture and Workspace

The frontend is a TypeScript/React single-page application in `web/`. It uses Vite for development/building, HashRouter for client routing, TanStack Query for server state, Zustand for shared realtime UI state, Axios for REST calls, and MapLibre/deck.gl for maps. The source tree is authoritative; per-file UI documentation mirrors it under [`web/src/`](web/README.md).

## Application setup

`web/src/main.tsx` imports the self-hosted fonts and `styles/index.css`; calls `initTheme()` (from `utils/theme.ts`) before rendering; and mounts `<App />` in `React.StrictMode`.

`App.tsx` wraps the application with `QueryClientProvider`, `HashRouter`, `AuthProvider`, `ThemeSync`, `RealtimeBridge`, `BrandingFavicon`, and a page-level error boundary. `BrandingFavicon` updates the browser-tab icon from the public branding endpoint before or after authentication. The shared query defaults are 30-second stale time, no refetch-on-window-focus, refetch-on-reconnect, and one retry. Protected page modules are lazy-loaded under `Suspense`.

## Routes and page access

Routes are hash-based (for example `/#/regional-grid`). Permission keys come from `contracts/permission_catalog.json`; `web/src/utils/routeConfig.ts` maps them to frontend routes and `web/src/utils/permissions.ts` maps tab grants to local tab identifiers.

| Hash route | Page | Page grant |
|---|---|---|
| `#/login` | Login | Public |
| `#/register` | Registration invitation | Public |
| `#/forgot-password` | Password reset request (the sign-in page's reset view) | Public |
| `#/reset-password` | Password reset completion | Public token flow |
| `#/verify-email` | Recovery-email verification | Public token flow |
| `#/` | Global Dashboards | `Global Dashboards` |
| `#/threat-telemetry` | Threat Telemetry | `Threat Telemetry` |
| `#/regional-grid` | Regional Grid | `Regional Grid` |
| `#/threat-hunting` | Threat Hunting & IOCs | `Threat Hunting & IOCs` |
| `#/aiops-rca` | AIOps RCA | `AIOps RCA` |
| `#/fiber-incidents` | Fiber Incident Console | `Fiber Incident Console` |
| `#/shift-logbook` | Shift Logbook | `Shift Logbook` |
| `#/reporting` | Reporting & Briefings | `Reporting & Briefings` |
| `#/operational-email` | Operational Email | `Operational Email` |
| `#/resources` | Resource Allocation | `Resource Allocation` |
| `#/admin` | Administration | `Settings & Admin` (navigation also requires an admin section grant) |
| `#/account` | Account settings | None (any signed-in user) |
| `#/keyword-analysis` | Keyword Analysis | `Keyword Analysis` |
| any other `#/` path | Not found (404) | Signed in; signed-out users go to `#/login` |

After successful login, the browser navigates to the first navigation route whose page permission the user holds (`homePath`), or to Account settings when the user holds no page. `ProtectedLayout` keeps the app shell mounted and `PageGuard` checks the exact page grant. A logged-in user lacking a page grant sees the access-denied page inside the normal layout; the guard does not silently log the user out or redirect to another page. Unknown paths, page render failures, and stale page code after a deploy also have status pages ([StatusPages](web/src/pages/StatusPages.md)).

Tabs are filtered by `web/src/utils/permissions.ts`. Personal settings (profile, password, recovery email, theme) are on Account settings (`#/account`), open to any signed-in user. Admin tabs require their exact `tab.admin.*` grant. Individual controls may need a distinct action grant. Server dependencies remain authoritative for all reads/writes. See [`PERMISSIONS.md`](PERMISSIONS.md) and [`API.md`](API.md).

Fiber Outage ONPAGE includes optional text inputs for Rcount, Maps URL, and Closest Hand Hole. Follow-up and resolution composers omit their unused status inputs.

Operational Email is a standalone page protected by its page grant. Its compose panel supports twelve structured templates, including Fiber Incident Update for the incident-scoped sender, automatic Central timezone labels, searchable Fiber-contact BCC selectors only on Fiber Outage and Fiber Outage Resolution, and ONPAGE selectors only on After-Hours ONPAGE and Fiber Outage ONPAGE. Fiber Maintenance selections create one message per company with only that company's circuits, A/Z locations, and contacts; each circuit ID is shown beside its A/Z locations on a separate line. Matched contacts are in To and Global From is always in Cc alongside administrator-configured defaults and sender edits. Scheduled Fiber Maintenance uses the same company split. BCC recipients carry forward to linked follow-ups/resolutions and linked maintenance messages. Fiber Maintenance subject/message previews are rendered per company from shared defaults and are read-only. Date/time form fields use browser calendar/time controls; planned maintenance windows use `MM/DD/YY HH:MM AM/PM` followed by CST/CDT, and other date/time fields append a timezone suffix only where the template includes one. Fiber Outage requires a manually entered nearest-crossroads Location; Network Orders/Circuit IDs are optional and do not fill Location. Fiber Outage ONPAGE sends ONPAGE contacts to To with Global From on Cc. Maintenance Notification combines operational and departmental effects in one optional Expected impact box; Maintenance Start/Complete carry that impact forward. Fiber Maintenance includes MOP Type choices (Demand, Standard, Emergency) and Expected impact. The Network Orders/Circuit IDs multi-picker is searchable; pasting configured IDs selects matching records, routes their mapped Fiber contacts to To, and fills their A/Z fields on Fiber Maintenance, while Fiber Outage Location stays manual.

Selected-circuit Fiber Outage creates one company-specific message with mapped Fiber recipients in To and Global From in Cc; its scheduled sends use the same split. BCC copies include circuit/network-order fields only for circuits whose company matches the Fiber contact; other contacts get the remaining message with those fields omitted. The same rule applies to ONPAGE circuit selections and linked outage updates/resolutions. Without selected circuits, To defaults to Global From. Fiber contact names/phones are not autofilled into message text, and mapped To contacts are not copied automatically to BCC. Grouped sources appear once in source selectors; linked updates, resolutions, and maintenance start/completion messages fan out per company with a successful original delivery and preserve that company's recipients and circuit subset.

Maintenance Start selects a successfully sent Maintenance or Fiber Maintenance notice and inherits its fields and recipients; a grouped Fiber Maintenance source sends one start notice per company with a successful original delivery. Maintenance Complete can close out the same source types, carries the Fiber source's Network Orders/Circuit IDs and paired A/Z locations into its read-only field, includes Fiber details, and similarly fans out once per successfully notified company. Both support administrator-configured, sender-editable default Cc. The HTML alternative bolds structured Network Orders/Circuit IDs while preserving the plain-text body. Operational Email sends plain-text and preformatted HTML alternatives with preserved line breaks and no automatic subject prefix. One-time/daily/weekly schedules, attached Morning Reports sourced from the latest Global Dashboard shift analysis, and linked maintenance/fiber-outage follow-ups are also supported. Administrators manage shared template defaults and reusable signatures; each page-authorized user can customize a message and select the default, another active signature, or no signature.

Settings & Admin includes Email Contacts and Network Orders & Circuits tabs. Their React Query views load the ordered Fiber/ONPAGE directories and A/Z circuit mappings, including reciprocal associated-circuit links, from tab-authorized read endpoints. Users with the matching tab grant can export the displayed rows as CSV; Network Orders/Circuits exports include the semicolon-separated association IDs. Administrator-only replacement endpoints save edits. The shared `SearchableMultiSelect` shows checked options and removable selected chips. In Operational Email, each explicitly selected circuit includes only its immediate associations; auto-included circuits do not trigger further expansion. The Network Orders/Circuit IDs details field and configured-ID paste path remain available for manual entry.

## Authentication and REST client

`AuthContext` keeps the opaque API session token and public user object in `sessionStorage` (`noc_token`, `noc_user`). It refreshes with `GET /auth/me`; a transient network/API error retains the session, while an explicit 401 clears it. Logout requests server revocation and clears the browser state immediately. Recovery-email verification signals a user refresh in the current tab and same-origin tabs.

`web/src/utils/api.ts` creates an Axios client with relative base URL `/api/v1`. Its request interceptor attaches `Authorization: Bearer ...` from session storage. Its response interceptor:

- On 401, clears credentials, emits `noc:unauthorized`, redirects to `#/login`, and rejects the original request.
- On 403, shows a **Permission required** warning toast (key `permission-denied`, so repeated denials replace rather than stack), preserves the session, and exposes the structured permission message to the caller.

Production nginx proxies `/api/` and `/ws` to the API; the `/api/v1/llm/` prefix allows six minutes for report-generation calls with a five-minute backend budget. The Vite dev server proxies the same paths to `VITE_API_URL` (default `http://localhost:8101` on `main`; the `dev` branch uses host port `8102`) with matching six-minute request/upstream timeouts. Compose uses the `noc-ifc-api` host-gateway alias on `main`.

## Page guide

### Global Dashboards

Four URL-backed tabs (`?tab=operational|global|internal|brief`): Operational, Global risk, Internal risk, and Unified brief, split into `pages/dashboard/`. Operational shows 24-hour counts, the NOC IFS handoff brief and security audit, live and pinned articles, and KEV/cloud/hazard lists. Dashboard queries poll at 15–300 second intervals according to their data source. Unified and Global brief panels offer a browser-native **Export PDF** flow, using the shared branded print document. See [DashboardPage](web/src/pages/DashboardPage.md).

Global Risk uses the API's cyber, physical, and overall CIS scores/levels, shows each component's completeness with deterministic evidence and adjustments, and includes the Global Threat Brief. Internal Risk displays the latest assessment status/snapshot, history, hardware/software correlations, and Internal Asset Risk Brief. Unified uses the more severe available Global/Internal assessment and marks partial inputs, but its saved narrative includes qualitative posture labels rather than raw CIS components, settings, or source diagnostics. Risk overrides and scheduler forms are in Administration > Application settings, not on Dashboard. All briefs render as Markdown through the shared `BriefPanel`. Unified, global, and internal brief generation returns a generation ID; the page polls every two seconds and keeps the ID in `sessionStorage` across SPA navigation. Brief broadcasts require `reports.dispatch`.

### Threat Telemetry

Four URL-backed tabs (`?tab=rss|kev|cloud|crime`): RSS triage, CISA KEV, Cloud services, and Perimeter crime, split into `pages/threat-telemetry/`. RSS triage has Live, Pinned, Low score, and Unscored feeds, a debounced search, category filter, pagination, and an article detail panel with score factors/evidence, confidence/status, source tier, legacy score, and permission-gated pin/boost/BLUF actions (which also need Dashboard Operational access). Every sync action requires `data.sync` plus its tab grant. See [ThreatTelemetryPage](web/src/pages/ThreatTelemetryPage.md). The crime feed is Little Rock CAD data geocoded and measured from the Little Rock headquarters point.

The Threat Telemetry filter uses the current categorizer labels, including all nine non-General categories. `KeywordAnalysisPage` retains color mappings for the legacy `Physical Security` and `Severe Weather` labels so older stored articles remain recognizable.

### Regional Grid

Six URL-backed tabs (`?tab=geospatial|executive|hazard|matrix|alerts|atmos`): Geospatial overlay, Executive dashboard, Hazard analytics, Location matrix, Weather alerts log, and Atmos weather, split into `pages/regional-grid/` with shared data in `useRegionalData`. See [RegionalGridPage](web/src/pages/RegionalGridPage.md). The Executive brief and exposure charts keep their independent selected forecast date/site-type scope and distinguish present-time hazards from that date's forecast. Hazard Analytics has one site-type selection that scopes current exposure, the selected-day outlook, per-type charts and summaries, named site callouts, response recommendations, AI brief, PDF, CSV, and hazard SitRep. Its deterministic before/during/immediately-after/following-hours checklist is tied to supplied current hazard labels and NWS forecast text; the AI brief adds a separate evidence-bounded assessment. Both tabs offer print-optimized executive PDFs with fixed-layout charts; the app shell is removed from print layout and report sections flow naturally to avoid blank pages. All operational maps use a local contiguous-US MapLibre style with Census state boundaries, Arkansas and neighbor-county outlines, and a checked-in Arkansas primary/secondary road overlay; no remote world tiles or basemap style is required. Deck.gl overlays remain live and are requested only when enabled; GeoJSON requests and map compilation cover the whole region regardless of the map view, so panning or zooming never drops layers or impacted sites. Site markers render before optional overlays. The API retains its positional six-item response; the frontend reads positions 0, 2, 4, and 5 for processed geometry, diagnostics, all affected sites, and analytics, and derives the visible affected-site list locally so CAP expiry is applied immediately. The route's response order is documented in [`ARCHITECTURE.md`](ARCHITECTURE.md).

Weather preferences are per authenticated user. Atmos Weather includes a selected-site forecast, NWS alert preferences, SPC outlooks, and an embedded radar view. Executive and Hazard share a weekly multi-site NWS outlook and cached SPC Day 1–3 categorical, hazard-probability, and significant-area feeds. `ForecastCharts` and `forecastMetrics` produce authorized-site priority breakdowns and explain that SPC polygons are outlook matches, not facility-specific odds; Day 1–2 significant-event hatching uses the published EF2+/2-inch/74-mph definitions and 10%-within-25-miles threshold, while Day 3 is a combined product. On Executive, a separate selected-day AI forecast brief complements the unified current-exposure plus selected-day executive brief; both require `reports.generate`. Users with `email.send` can email the selected day from either outlook tab. The server validates the compact metric contract and builds the email charts. SPC Days 4–8, fire-weather, and excessive-rainfall products are linked as national context but are not site-intersected. NWS alert data refreshes from the backend every 15 seconds for display while a single worker request is made at most once per 60 seconds. Active alert views enforce CAP `expires`; expected event-ending time is displayed separately. Feed freshness/error and any state-level geometry fallback are visible to operators. Wildfire footprints are estimated detection geometry and are distinct from reported fire perimeters.

### Threat Hunting & IOCs

Three URL-backed tabs (`?tab=ioc|hunt|siem`): Global IOC matrix, Deep hunt, and Elastic SIEM, split into `pages/threat-hunting/`. The IOC matrix reads extracted indicators for a 3, 7, 14, or 30 day window (72 hours by default), with search, type filtering via the indicator mix, formula-safe CSV export, and a detail panel with source articles and external pivots. See [ThreatHuntingPage](web/src/pages/ThreatHuntingPage.md).

Deep Hunt searches article title, summary, and full content by an OR combination of parsed terms over 1–30 days (the UI offers 7–30 days) and displays all of at most 30 matches. `buildDetectionPackage()` is a frontend template generator: it excerpts results, extracts CVE-shaped strings, and creates generic Splunk/Elastic query and YARA stub text. It does **not** call an LLM or validate generated detection rules.

Elastic SIEM displays a local cache of high-severity events. Manual synchronization requires the SIEM tab and `data.sync`; AI triage requires the legacy `ai.functions.trigger` grant and sends at most 50 bounded events.

### AIOps RCA

Rebuilt in `pages/aiops-rca/` (see [AiopsRcaPage](web/src/pages/AiopsRcaPage.md)). URL-backed tabs Active board (`?tab=board`), Predictive analytics (`patterns`), and Global correlation (`global`) use `tab.aiops-rca.board`, `tab.aiops-rca.predictive`, and `tab.aiops-rca.correlation`. While Live is on, board polling is ten seconds and analysis polling sixty; analysis runs only with `aiops.rca.run`. AIOps sockets additionally require Active Board access. The Show/Hide radar, warnings, and watches buttons are supplied by `MapControls` through `<MapContainer weather>` and remembered per browser across pages (also used on Resource Allocation, Regional Grid, and the Threat Telemetry crime map) and radar draws `RadarTiles` in `ConusMap`: NOAA MRMS base-reflectivity WMS tiles fetched at the zoom being viewed (sharp at state level, coarse at CONUS level), refreshed every minute while shown, independent of Live/Paused, drawn beneath sites.

The map distinguishes:

- **Up / Clear**: no unresolved alerts.
- **Down / Action Required**: unresolved alert without a later workflow state.
- **Needs Dispatch**, **Investigating**, and **Ticket Dispatched**: workflow annotations for unresolved incidents.
- **Under Maintenance**: independent blue outline; it does not hide green health or an active alert state.

Acknowledgment hides alerts from the uncorrelated alert list but does not resolve them; active issue counts continue to include acknowledged unresolved alerts. Mark Site Up calls `POST /rca/resolve-site`, resolves every unresolved site alert, clears Needs Dispatch and investigation state, and leaves maintenance metadata separate. Site dialogs let authorized users manage investigation, dispatch, Needs Dispatch, and maintenance/ETR. Co-located sites use a stable radial offset with spokes. The unused `AIOpsMap` helper still contains an older map behavior and is not imported by the routed AIOps page.

### Fiber Incident Console

The Active Incidents tab polls a compact board every 3 seconds, shows the same icon figure strip as the AIOps and Resource Allocation boards (unique affected fiber in miles and kilometers, assigned/dispatched/deployed/incomplete crew totals with company/type breakdown), a full-width map, and a card grid of active incidents with Details, Brief (per-incident AI brief dialog), and Close, and rotates the selected incident every 10 seconds; selecting a row or map span focuses the incident and opens its detail. The roadless fiber map uses the shared local CONUS basemap, omitting Arkansas road layers for this page only. Each span is colored by its own state (damaged red; repaired yellow while the incident is still in progress; green once the whole incident is restored), splices (cyan) and handholes (violet) are drawn only on the route-endpoint picker map (where a click whose 16 px target covers several points opens a chooser, and a station ID shared by more than one loaded point is sent as the chosen point's GlobalID), and hovering a cable or an incident span over it shows one combined popup (cable details plus each affecting incident's status and that span's own state), with a click on either opening the incident; overlapping incidents remain separately selectable from the board cards. The Add Incident wizard captures, one step at a time with a final review, explicit-offset start time, original A/Z splice points, a required contact method, optional circuits, and optional initial counted company/crew-type groups with lead names. Companies & Crew Types configures reusable company/type names only. Initial and later incident-group forms collect the primary lead name, phone, and email separately from the retained roster lead names; each group needs a valid phone or single email. Client and server validation show field-level errors. Released groups stop counting as deployed or incomplete without requiring Work completed and cannot be changed afterwards.

`fiber.incidents.manage` enables company/type configuration, counted group assignment/editing, server-timestamped Central-time milestones, additional connected damage routes, range restoration, and timeline notes. Mutations cancel stale detail reads, apply the server-returned detail, and refetch the exact query; the Affected spans section collapses and paginates 25 items at a time. `fiber.incidents.communications.send` enables company-group drafts with editable recipients and a complete per-company preview; send/retry uses the shared Operational Email sender/history without requiring the Operational Email page grant. `fiber.incidents.close` enables unresolved-work confirmation, close, and KMZ retry; successful closure starts an asynchronous AI brief and the generation ID is returned to the browser. History has a direct AI brief view; manual regeneration still requires `reports.generate`. The read-only KMZ download appears in the archive detail. `page.fiber-incidents` alone allows read-only board, history, and artifact download.

The ArcGIS integration section in Administration → ArcGIS integration (shown with the Application settings tab grant; editing needs `settings.application.manage`) configures the fiber network's SQL Server source: connection details, a write-only SQL password, a connection test, point/cable schema and table names, column discovery, ICM role mappings (including the optional cable Enabled column and existing status codes), and optional fields. Every SQL Server query runs in the separate fiber-gateway service; the browser and the API never connect to the source.

### Shift Logbook

Two URL-backed tabs. **Active shift** shows today's counts, the entry composer (with an AIOps draft for users who can run RCA analysis), today's timeline, and the Shift / End of day / Week handoff report, which is added to the log; a source-only fallback after LLM failure or the five-minute deadline shows a warning notice. **History** searches a date range (default 7 days), groups entries by day, and offers CSV export to everyone and a role filter to holders of `logbook.roles.all`. Deleting asks for confirmation and stores `is_deleted`; the API does not return deleted entries, so there is no restore control.

Auto-Draft requires `AIOps RCA` page access, `aiops.rca.run`, and the Active Board or Predictive Analytics tab; it fetches the scoped board and analysis and appends the generated incident-duration lines to the unsaved form.

### Reporting & Briefings

Three URL-backed tabs: Daily Fusion (`daily`), Report builder (`builder`), and Shared library (`library`); see [ReportingPage](web/src/pages/ReportingPage.md). Daily Fusion lists archived reports by Central date, generates the previous day's report, and emails the selected one. The builder searches articles (up to 30 matches), selects sources, and polls asynchronous generation; the finished report survives navigation for the session and can be saved, emailed, or exported through the browser's native print dialog. Exported PDFs use the shared branded cover/footer document; no server-side PDF renderer is used. The library lists saved reports with a search and opens each in a dialog. Recipient lists are validated by the server (up to 20 comma/semicolon-separated addresses, no line breaks). Report prose is emoji-stripped on generation, edit/save, API read, display, print, and email; legacy persisted bodies are cleaned when returned without a data migration.

### Keyword Analysis

Five URL-backed tabs: Overview, Keywords, Categories, Timeline, and Cross-reference; see [KeywordAnalysisPage](web/src/pages/KeywordAnalysisPage.md). The page reads persisted analytics from `/keyword-analysis/*` and does not re-run scoring in the browser. Ranked figures use one-hue bar lists, the timeline splits counts, match rate, and average score into separate charts (no second y-axis), and the cross-reference is a one-hue heatmap; keywords open a dialog with their 30-day trend and latest articles. Recategorization processes stored articles in server batches and requires the legacy `ai.functions.trigger` grant.

### Account settings and Admin

Account settings (`#/account`, from the sidebar user card) has Profile, Password, Recovery email (individual accounts), and Appearance; see [AccountSettingsPage](web/src/pages/AccountSettingsPage.md). The old `#/settings` link redirects to Admin or Account settings.

Admin has twelve tab-controlled sections: Facilities, Email Contacts, Network Orders & Circuits, Internal Assets, RSS Sources, AI & SMTP, Application Settings, ArcGIS Integration (uses the Application Settings tab grant), Users & Roles, Audit Log, Backup & Restore, and Danger Zone, each shown for its `tab.admin.*` permission; the Resource Allocation section is shown for `resources.settings.manage`. Editing inside a section needs that section's area ability (for example `settings.email-contacts.manage` or `backup.manage`), matching the API. Tab visibility does not imply mutation permission. Users & Roles assigns several roles per user with a searchable multi-select (roles the viewer cannot assign stay on the account and are listed beside it; protected accounts are read-only; area moderators see only the directory's role column; full administrators get **Preview as roles**, which reloads the app under the chosen roles with a yellow banner to stop, see [role shadowing](PERMISSIONS.md#role-shadowing-preview)), creates roles in a step-by-step wizard dialog with a final summary, and edits role permissions by ID.

The ArcGIS integration section holds the fiber network's SQL Server source: connection details, a write-only SQL password, and per-table point/cable role mappings. Connection test and column discovery are explicit operator actions; neither reads data rows, and neither can write to the source database. A `GATEWAY_UNAVAILABLE` result means the fiber-gateway service did not answer or rejected the API's token.

Each section is a file under `web/src/pages/admin/`, documented in [pages/admin](web/src/pages/admin/README.md). Results show as toasts, destructive actions confirm in a dialog (the most destructive by typing a word), and Backup & restore persists its active restore id in `localStorage`, reopens on return to Administration, and resumes `/restore-status` polling after navigation or reload. A separate global host checks the public active-restore endpoint on load, on window focus, and when an API call returns `restore_in_progress`, polls it only while a restore is active, and shows a persistent maintenance toast on every route, including login.

## Shared components and state

- Branding is loaded from the public `GET /system/branding` endpoint so the auth shell can render before login. Names, logos, curated icons/labels, and brand colors feed the shell and report-print documents; theme palettes and risk/status colors remain independent. Missing/unavailable settings fall back to `DEFAULT_BRANDING`.
- `Layout` opens the [`CommandPalette`](web/src/components/CommandPalette.md) quick-open search (pages, their tabs, and starred views) with Ctrl+K or Cmd+K. Tab lists and their grant rules live in [`utils/pageTabs.ts`](web/src/utils/pageTabs.md), shared by the pages and the palette.
- `Layout` has a **Starred** sidebar group for pages and tabs the user stars from the header (saved on the account through `POST /auth/update-favorites`).
- `Layout` filters sidebar links by page permission and shows the individual-account recovery reminder as a toast. Display accounts are exempt.
- Notifications use toasts (`utils/toast.ts`, `components/ui/Toaster.tsx`): permission denials, restore maintenance, the recovery reminder, critical AIOps alerts, and form results on redesigned pages. Pages awaiting the redesign still use browser `alert()` for results.
- `MapContainer` waits for a non-zero size using `ResizeObserver` and implements **window-fill CSS positioning**, not the browser Fullscreen API. `ConusMap` resizes its renderer when the map element changes size, moves the shared (reused) MapLibre instance to the page's `initialViewState` on mount, and shows zoom in, zoom out, and reset-view buttons at the top left; compact facility, Atmos, and radar maps use a responsive 2:1 frame with minimum and maximum heights.
- The Appearance section of Account settings offers 22 themes, stores the choice in localStorage, and posts it to the signed-in account. Themes change colors only (never fonts), so switching does not shift layout. `ThemeSync` applies the saved account theme after user refresh.
- `MarkdownContent` renders report, brief, and detection-package Markdown (headings, paragraphs, lists, quotes, tables, fenced code, emphasis, inline code, and safe links) without rendering raw HTML. Its parser also renders the Regional Grid SitRep brief for email.
- While AI is off (`ai_enabled: false` from `GET /system/status`, read through `useIntegrations`), AI actions are disabled with the tooltip "AI is disabled." and AI content areas with nothing to show render `AiOffState` (robot-slash icon): the dashboard briefs and handoff brief, readiness brief, Regional Grid executive briefing, Daily Fusion, Report builder, SIEM triage, and article BLUF. Content generated earlier stays visible. While outbound email is off (`email_enabled: false`), send buttons (brief broadcasts, Regional Grid sitreps, report email, AIOps **Send ticket**, Operational Email **Send now**) are disabled with a tooltip naming where to turn SMTP on; Operational Email schedules can still be saved. An unknown status (`null`) leaves every action enabled. Both rules come from [`useSystemStatus`](web/src/hooks/useSystemStatus.md).
- Zustand's `useAppStore` holds the latest dashboard push payload, socket state, investigating-site list, and outbound message callback. TanStack Query holds endpoint data and is invalidated/merged by the WebSocket hook.

`useAIOpsWebSocket` uses `ws`/`wss` on the current browser host and places the opaque token in the query string because the browser WebSocket API cannot attach a custom Authorization header. It reconnects with capped exponential backoff unless the server closes with policy code 1008. It handles `dashboard_update`, `INVESTIGATING_UPDATE`, and `RCA_UPDATE`; newly observed CRITICAL/HIGH IDs can trigger browser notifications.

## Timezone and themes

`web/src/utils/timezone.ts` treats server date strings without an explicit offset as UTC and formats in `America/Chicago`. Theme variables live in `styles/theme.css` and `themes/themes.css`; `standard` uses the base palette. Styling uses Tailwind CSS v4 through `@tailwindcss/vite`: [`styles/index.css`](web/src/styles/index.md) enables Tailwind's reset and maps the theme variables to Tailwind colors (`bg-card`, `text-fg-muted`, `border-line`, `text-accent-blue`, ...) so utilities follow the theme selector. There are no global element styles. Redesigned pages use `PageShell` and the shared components in [`components/ui/`](web/src/components/ui/README.md); in development, `#/ui-kit` renders all of them.

## Development and production build

```bash
cd web
npm ci
npm run dev
npm run lint
npm run build
```

`npm run lint` runs Oxlint (`web/.oxlintrc.json`): JavaScript correctness rules, the `typescript-eslint` recommended rules Oxlint implements, its native React rules (rules of hooks, exhaustive deps, and React Compiler checks such as set-state-in-effect, purity, and preserve-manual-memoization), and Fast Refresh `only-export-components`. Oxlint does not depend on the TypeScript package, so the project uses a single TypeScript 7; existing `eslint-disable` comments are honored. Pages awaiting the redesign, and components only they use, are listed in the config with untyped-data and effect/memo/purity findings lowered to warnings; remove a file from that list when its page is rewritten. New code must lint without errors.

The Vite development server listens on container port 5173 and uses polling for Docker file mounts; main's `dev` profile publishes HMR on host port 5173. Production `web/Dockerfile` compiles to `dist/` and serves the static bundle through nginx on container port 5173 (host port 8501). The `dev` branch uses HMR port 5174 and production web port 8503. Production frontend changes require rebuilding/recreating `web`.
