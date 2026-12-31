# Frontend Architecture and Workspace

The frontend is a TypeScript/React single-page application in `web/`. It uses Vite for development/building, HashRouter for client routing, TanStack Query for server state, Zustand for shared realtime UI state, Axios for REST calls, and MapLibre/deck.gl for maps. The source tree is authoritative; per-file UI documentation mirrors it under [`web/src/`](../web/README.md).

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
| `#/sso/callback` | Microsoft SSO handoff and explicit account-link confirmation | Public one-time flow |
| `#/` | Global Dashboards | `Global Dashboards` |
| `#/threat-telemetry` | Threat Telemetry | `Threat Telemetry` |
| `#/regional-grid` | Regional Grid | `Regional Grid` |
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

After successful login, the browser navigates to the first navigation route whose page permission the user holds (`homePath`), or to Account settings when the user holds no page. `ProtectedLayout` keeps the app shell mounted and `PageGuard` checks the exact page grant. A logged-in user lacking a page grant sees the access-denied page inside the normal layout; the guard does not silently log the user out or redirect to another page. Unknown paths, page render failures, and stale page code after a deploy also have status pages ([StatusPages](../web/src/pages/StatusPages.md)).

Tabs are filtered by `web/src/utils/permissions.ts`. Personal settings (profile, password, recovery email, theme) are on Account settings (`#/account`), open to any signed-in user. Admin tabs require their exact `tab.admin.*` grant. Individual controls may need a distinct action grant. Server dependencies remain authoritative for all reads/writes. See [`PERMISSIONS.md`](../administration/PERMISSIONS.md) and [`API.md`](../reference/API.md).

Fiber Outage ONPAGE includes optional text inputs for Rcount, Maps URL, and Closest Hand Hole. Follow-up and resolution composers omit their unused status inputs.

Operational Email is a standalone page. Users need its page permission to open it. The composer has 13 catalog entries:

- 11 established workflow templates;
- Fiber Maintenance Notification, separate from Maintenance Notification;
- Fiber Incident Update for the incident-scoped sender.

The composer uses Central time labels. It provides searchable Fiber-contact BCC selectors for Fiber Outage and Fiber Outage Resolution. After-Hours ONPAGE and Fiber Outage ONPAGE use ONPAGE contact selectors.

Fiber Maintenance creates one message per company. Each message contains only that company's circuits, A/Z locations, and contacts. It shows each circuit ID beside its A/Z locations. Mapped contacts go in To; Global From always goes in Cc with administrator-configured defaults and sender edits. Scheduled Fiber Maintenance uses the same company split. The per-company previews use shared defaults and are read-only. Linked BCC recipients carry forward to follow-ups, resolutions, and maintenance messages.

Planned maintenance windows use `MM/DD/YY HH:MM AM/PM` followed by CST/CDT. Other date/time fields show a time-zone suffix only when the template defines one.

Other template behavior:

- Fiber Outage requires a manually entered nearest-crossroads Location. Selecting Network Orders/Circuit IDs does not fill the Location.
- Fiber Outage ONPAGE sends ONPAGE contacts to To and Global From to Cc.
- Maintenance Notification has one optional Expected impact field for operational and departmental effects. Maintenance Start, Cancelled, and Complete carry that field forward.
- Fiber Maintenance includes MOP Type choices (Demand, Standard, Emergency) and an Expected impact field.
- The searchable Network Orders/Circuit IDs picker accepts pasted configured IDs. It selects matching records, routes mapped Fiber contacts to To, and fills the A/Z fields for Fiber Maintenance.

Selecting circuits for Fiber Outage creates one message per company. The message puts mapped Fiber contacts in To, Global From in Cc, and includes only that company's circuits. Scheduled sends use the same split.

Each BCC copy includes circuit and network-order fields only for circuits mapped to that contact's company. Other BCC recipients receive the rest of the message without those fields. This rule also applies to ONPAGE circuit selections and linked outage updates or resolutions. Without selected circuits, To defaults to Global From.

Fiber contact names and phone numbers are not added to the message text. Contacts in To are not copied automatically to BCC. Grouped sources appear once in source selectors. Linked updates, resolutions, and maintenance follow-ups are sent once per company with a successful original delivery. Each message keeps that company's recipients and circuit subset.

Maintenance Start links to a successfully sent Maintenance Notification or Fiber Maintenance Notification. It inherits the source fields and recipients. A grouped Fiber Maintenance source creates one start message for each company whose original message was sent.

Maintenance Cancelled links to the same source types. It requires a cancellation reason, inherits Network Orders/Circuit IDs and paired A/Z locations, and creates one message for each company that received the source.

Maintenance Complete closes out the same source types. It carries forward Fiber details and uses the same company-specific routing. All three follow-up templates support administrator-configured default Cc addresses that the sender can edit.

Email messages include plain-text and preformatted HTML alternatives. The HTML version bolds structured Network Orders/Circuit IDs and preserves line breaks. The subject receives no automatic prefix. The page supports one-time, daily, and weekly schedules; Morning Reports attached from the latest Global Dashboard shift analysis; and linked maintenance and Fiber Outage follow-ups.

Administrators manage shared template defaults and reusable signatures. Every user with page access can edit a message and choose the default signature, another active signature, or no signature.

Settings & Admin includes **Email Contacts** and **Network Orders & Circuits** tabs. Their views load the ordered Fiber/ONPAGE directories and A/Z circuit mappings from read endpoints protected by tab permissions. The circuit mappings include reciprocal associated-circuit links.

Users with the matching tab permission can export the displayed rows as CSV. Network Orders/Circuits exports include semicolon-separated association IDs. Only administrators can save edits through the replacement endpoints. The shared `SearchableMultiSelect` displays checked options and removable selection chips.

In Operational Email, each explicitly selected circuit adds its immediate associations only. Auto-included circuits do not add further associations. The Network Orders/Circuit IDs field and paste-to-select path remain available for manual entry.

## Authentication and REST client

`AuthContext` stores the opaque API session token and public user object in `sessionStorage` as `noc_token` and `noc_user`. Password sign-in and Microsoft SSO both use `acceptSession` to store the server-issued session. The sign-in page shows Microsoft only when `GET /auth/microsoft/status` reports that it is enabled.

After Microsoft redirects back, the callback page removes the handoff code from the hash URL. It then exchanges the code for a session or asks the user to confirm the existing NOC username and password to link the identity. Both actions also require the short-lived HttpOnly browser-binding cookie set by the API callback.

The client refreshes the user with `GET /auth/me`. A temporary network or API error keeps the session; an explicit `401` clears it. Logout asks the server to revoke the session and clears browser state immediately. Recovery-email verification signals the current tab and other same-origin tabs to refresh the user.

The Administration > Auth section reads and edits Microsoft Entra settings through protected endpoints. It never receives the client secret; blank secret input keeps the saved value. Database overrides take precedence over `.env` and require an API restart.

`web/src/utils/api.ts` creates an Axios client with relative base URL `/api/v1`. Its request interceptor attaches `Authorization: Bearer ...` from session storage. Its response interceptor:

- On 401, clears credentials, emits `noc:unauthorized`, redirects to `#/login`, and rejects the original request.
- On 403, shows a **Permission required** warning toast (key `permission-denied`, so repeated denials replace rather than stack), preserves the session, and exposes the structured permission message to the caller.

Production nginx proxies `/api/` and `/ws` to the API; the `/api/v1/llm/` prefix allows six minutes for report-generation calls with a five-minute backend budget. The Vite dev server proxies the same paths to `VITE_API_URL` (default `http://localhost:8101` on `main`; the `dev` branch uses host port `8102`) with matching six-minute request/upstream timeouts. Compose uses the `noc-ifc-api` host-gateway alias on `main`.

## Page guide

### Global Dashboards

Five URL-backed tabs (`?tab=operational|infrastructure|global|internal|brief`): Operational, Infrastructure, Global risk, Internal risk, and Unified brief, split into `pages/dashboard/`. Operational shows 24-hour counts, the NOC IFS handoff brief and security audit, live and pinned articles, and KEV/cloud/hazard lists. Dashboard queries poll at 15–300 second intervals according to their data source. Unified, Global, and Infrastructure brief panels offer a browser-native **Export PDF** flow using the shared branded print document. See [DashboardPage](../web/src/pages/DashboardPage.md).

Global Risk uses the API's cyber, physical, and overall CIS scores/levels, shows each component's completeness with deterministic evidence and adjustments, and includes the Global Threat Brief. Internal Risk displays the latest assessment status/snapshot, history, hardware/software correlations, and Internal Asset Risk Brief. Unified uses the more severe available Global/Internal assessment and marks partial inputs, but its saved narrative includes qualitative posture labels rather than raw CIS components, settings, or source diagnostics. Risk overrides and scheduler forms are in Administration > Application settings, not on Dashboard. All briefs render as Markdown through the shared `BriefPanel`. Unified, global, and internal brief generation returns a generation ID; the page polls every two seconds by default (Global every second) and keeps the ID in `sessionStorage` across SPA navigation. Manual Global Brief runs bypass the LLM response cache and show provider-reported token-usage diagnostics after the first completion; other brief panels keep their existing behavior. Brief broadcasts require `reports.dispatch`.

### Threat Telemetry

Threat Telemetry has four URL-backed tabs: RSS triage (`rss`), CISA KEV (`kev`), Cloud services (`cloud`), and Perimeter crime (`crime`). Their components live in `pages/threat-telemetry/`.

RSS triage includes Live, Pinned, Low score, and Unscored feeds; debounced search; category filters; and pagination. The article detail panel shows score factors, evidence, confidence, status, source tier, and legacy score. Pin, boost, and BLUF actions require their permission grants and Dashboard Operational access. Every sync action requires `data.sync` and the selected tab grant.

The crime feed contains Little Rock CAD data. It geocodes incidents and measures distance from the Little Rock headquarters point. See [ThreatTelemetryPage](../web/src/pages/ThreatTelemetryPage.md).

The Threat Telemetry filter uses the current categorizer labels, including all nine non-General categories. `KeywordAnalysisPage` retains color mappings for the legacy `Physical Security` and `Severe Weather` labels so older stored articles remain recognizable.

### Regional Grid

Regional Grid has six URL-backed tabs: Geospatial (`geospatial`), Executive (`executive`), Hazard (`hazard`), Matrix (`matrix`), Alerts (`alerts`), and Atmos (`atmos`). Their components live in `pages/regional-grid/` and share data through `useRegionalData`. See [RegionalGridPage](../web/src/pages/RegionalGridPage.md).

The Executive tab keeps its forecast date and site-type scope independent. It distinguishes current hazards from the forecast for the selected date. Hazard Analytics uses one site-type selection for current exposure, the selected-day outlook, charts, summaries, site callouts, recommendations, the AI brief, PDF, CSV, and hazard SitRep. Its deterministic timeline checklist uses current hazard labels and NWS forecast text. The AI brief adds a separate assessment limited to supplied evidence.

Both tabs can print executive PDFs with fixed-layout charts. The print layout hides the application shell and lets report sections flow to avoid blank pages.

Operational maps use a local contiguous-US MapLibre style. It includes Census state boundaries, Arkansas and neighboring-county outlines, and a checked-in Arkansas primary/secondary road overlay. The maps do not need remote world tiles or a remote basemap style. Deck.gl overlays are fetched only when enabled. GeoJSON requests and map compilation cover the whole region, so panning or zooming does not remove layers or affected sites. Site markers render before optional overlays.

The API keeps a six-position response. The frontend reads positions 0, 2, 4, and 5 for processed geometry, diagnostics, all affected sites, and analytics. It derives the visible affected-site list locally so CAP expiry takes effect immediately. The response order is documented in [`ARCHITECTURE.md`](ARCHITECTURE.md).

Weather preferences belong to each signed-in user. Atmos Weather shows a selected-site forecast, NWS alert preferences, SPC outlooks, and embedded radar.

Executive and Hazard share a weekly, multi-site NWS outlook. They also share cached SPC Day 1–3 categorical, hazard-probability, and significant-area feeds. `ForecastCharts` and `forecastMetrics` calculate priority breakdowns for authorized sites. The interface explains that SPC polygons are outlook matches, not site-specific odds. Day 1–2 significant-event hatching uses the published EF2+, 2-inch, and 74-mph definitions with a 10%-within-25-miles threshold. Day 3 is a combined product.

The Executive tab offers two separate briefs: an AI forecast brief for the selected day, and an executive brief combining current exposure with that day's forecast. Both require `reports.generate`. Users with `email.send` can email the selected day from either outlook tab. The server validates the compact metric contract and builds the email charts.

SPC Days 4–8, fire-weather, and excessive-rainfall products provide national context; they are not matched to individual sites. The backend refreshes NWS alert data for display every 15 seconds, but the Worker makes at most one provider request every 60 seconds. Active alert views enforce CAP `expires`; the expected event-ending time appears separately. The interface shows feed freshness, errors, and any state-level geometry fallback. Wildfire footprints are estimated detection areas, not reported fire perimeters.

### AIOps RCA

The AIOps RCA page is organized in `pages/aiops-rca/`; see [AiopsRcaPage](../web/src/pages/AiopsRcaPage.md). Its URL-backed tabs are Active board (`board`), Predictive analytics (`patterns`), and Global correlation (`global`). They require `tab.aiops-rca.board`, `tab.aiops-rca.predictive`, and `tab.aiops-rca.correlation`, respectively.

When Live is on, the board polls every 10 seconds and analysis polls every 60 seconds. Analysis runs only with `aiops.rca.run`. AIOps WebSocket connections also require Active Board access.

`MapControls` provides Show/Hide radar, warnings, and watches through `<MapContainer weather>`. The settings are remembered in the browser across pages. Resource Allocation, Regional Grid, and the Threat Telemetry crime map use the same controls. `ConusMap` draws radar through `RadarTiles`. It fetches NOAA MRMS base-reflectivity WMS tiles at the current zoom: sharp at state level and coarse at CONUS level. Radar refreshes once per minute while shown, regardless of the Live/Paused setting, and draws beneath site markers.

The map distinguishes:

- **Up / Clear**: no unresolved alerts.
- **Down / Action Required**: unresolved alert without a later workflow state.
- **Needs Dispatch**, **Investigating**, and **Ticket Dispatched**: workflow annotations for unresolved incidents.
- **Under Maintenance**: independent blue outline; it does not hide green health or an active alert state.

Acknowledgment hides alerts from the uncorrelated alert list but does not resolve them; active issue counts continue to include acknowledged unresolved alerts. Mark Site Up calls `POST /rca/resolve-site`, resolves every unresolved site alert, clears Needs Dispatch and investigation state, and leaves maintenance metadata separate. Site dialogs let authorized users manage investigation, dispatch, Needs Dispatch, and maintenance/ETR. Co-located sites use a stable radial offset with spokes. The unused `AIOpsMap` helper still contains an older map behavior and is not imported by the routed AIOps page.

### Fiber Incident Console

The Active Incidents tab refreshes its compact board every three seconds. It shows:

- incident counts and unique affected-fiber length in miles and kilometers;
- assigned, dispatched, deployed, and incomplete crew totals by company and crew type;
- a full-width map;
- active incidents in a card grid, with **Details**, **Brief**, and **Close** actions.

The selected incident rotates every 10 seconds. Selecting a row or map span focuses that incident and opens its details.

The roadless fiber map uses the shared local CONUS basemap. It omits Arkansas road layers on this page. Each span shows its own state: damaged spans are red, repaired spans are yellow while the incident remains open, and all spans become green once the full incident is restored.

The route-endpoint picker map also shows splices in cyan and handholes in violet. If a click is within 16 pixels of several points, the map opens a chooser. If several loaded points share a station ID, the selected point's GlobalID is sent.

Hovering over a cable or incident span shows one combined popup with cable details and each affected incident's status and span state. Clicking either opens the incident. Overlapping incidents remain separately selectable from their board cards.

The **Add Incident** wizard collects an explicit-offset start time, original A/Z splice points, a required contact method, optional circuits, and optional initial crew groups. The wizard collects these details one step at a time and shows a final review. Initial groups use configured company and crew-type names. **Companies & Crew Types** manages those reusable names only.

Each incident group has a primary lead name, phone, and email, separate from the retained roster lead names. A group must have a valid phone number or one email address. Client and server validation show field-level errors. A released group no longer counts as deployed or incomplete. It does not need a Work completed milestone and cannot be changed afterwards.

`fiber.incidents.manage` allows users to configure company/crew types, assign and edit counted groups, record Central-time milestones, add connected damage routes, restore a route range, and add timeline notes.

After a mutation, the page cancels stale detail reads, applies the server response, and refreshes the exact detail query. The Affected spans section can collapse and shows 25 items per page.

`fiber.incidents.communications.send` allows users to draft company-specific messages, edit recipients, and preview each company message. Send and retry use the shared Operational Email sender and history. They do not require the Operational Email page grant.

`fiber.incidents.close` allows users to confirm unresolved work, close an incident, and retry KMZ generation. A successful close starts an asynchronous AI brief and returns its generation ID to the browser. History has a direct AI brief view; manual regeneration also requires `reports.generate`. The archived incident detail provides a read-only KMZ download.

`page.fiber-incidents` by itself grants read-only access to the board, history, and artifacts.

The **ArcGIS integration** section is in Administration. It appears with the Application Settings tab grant; editing also requires `settings.application.manage`.

The section configures the fiber network's SQL Server source. It includes connection details, a write-only SQL password, a connection test, point/cable schema and table names, column discovery, ICM role mappings, and optional fields. Role mappings include the optional cable `Enabled` column and existing status codes.

Every SQL Server query runs in the separate `fiber-gateway` service. Neither the browser nor the API connects to the source directly.

### Shift Logbook

The Shift Logbook has two URL-backed tabs:

- **Active shift** shows today's counts, the entry composer, and today's timeline. Users who can run RCA analysis can draft an entry from AIOps. Shift, End of day, and Week handoff reports are added to the log. If the LLM fails or reaches its five-minute limit, a source-only fallback appears with a warning.
- **History** searches a date range (seven days by default) and groups entries by day. Everyone can export CSV. Users with `logbook.roles.all` can filter by role.

Deleting an entry requires confirmation and sets `is_deleted`. The API does not return deleted entries, so there is no restore control.

Auto-Draft requires `AIOps RCA` page access, `aiops.rca.run`, and the Active Board or Predictive Analytics tab; it fetches the scoped board and analysis and appends the generated incident-duration lines to the unsaved form.

### Reporting & Briefings

Three URL-backed tabs: Daily Fusion (`daily`), Report builder (`builder`), and Shared library (`library`); see [ReportingPage](../web/src/pages/ReportingPage.md). Daily Fusion lists archived reports by Central date, generates the previous day's report, and emails the selected one. The builder searches articles (up to 30 matches), selects sources, and polls asynchronous generation; the finished report survives navigation for the session and can be saved, emailed, or exported through the browser's native print dialog. Exported PDFs use the shared branded cover/footer document; no server-side PDF renderer is used. The library lists saved reports with a search and opens each in a dialog. Recipient lists are validated by the server (up to 20 comma/semicolon-separated addresses, no line breaks). Report prose is emoji-stripped on generation, edit/save, API read, display, print, and email; legacy persisted bodies are cleaned when returned without a data migration.

### Keyword Analysis

Five URL-backed tabs: Overview, Keywords, Categories, Timeline, and Cross-reference; see [KeywordAnalysisPage](../web/src/pages/KeywordAnalysisPage.md). The page reads persisted analytics from `/keyword-analysis/*` and does not re-run scoring in the browser. Ranked figures use one-hue bar lists, the timeline splits counts, match rate, and average score into separate charts (no second y-axis), and the cross-reference is a one-hue heatmap; keywords open a dialog with their 30-day trend and latest articles. Recategorization processes stored articles in server batches and requires the legacy `ai.functions.trigger` grant.

### Account settings and Admin

Account settings (`#/account`, from the sidebar user card) has Profile, Password, Recovery email (individual accounts), and Appearance; see [AccountSettingsPage](../web/src/pages/AccountSettingsPage.md). The old `#/settings` link redirects to Admin or Account settings.

Admin has twelve sections controlled by `tab.admin.*`: Facilities, Email Contacts, Network Orders & Circuits, Internal Assets, RSS Sources, AI & SMTP, Application Settings, ArcGIS Integration, Users & Roles, Audit Log, Backup & Restore, and Danger Zone. ArcGIS Integration uses the Application Settings tab grant. The Resource Allocation section uses `resources.settings.manage`.

Editing a section also requires its area ability, such as `settings.email-contacts.manage` or `backup.manage`. Seeing a tab does not grant permission to change its data.

Users & Roles supports multiple roles per user through a searchable multi-select. Roles the viewer cannot assign remain on the account and are listed separately. Protected accounts are read-only. Area moderators see only the role column in the directory. Full administrators can select **Preview as roles** to reload the application with the chosen roles; a yellow banner offers **Stop preview**. See [role shadowing](../administration/PERMISSIONS.md#role-shadowing-preview). Administrators can also create roles through a step-by-step wizard with a final summary and edit permissions by ID.

The ArcGIS integration section holds the fiber network's SQL Server source: connection details, a write-only SQL password, and per-table point/cable role mappings. Connection test and column discovery are explicit operator actions; neither reads data rows, and neither can write to the source database. A `GATEWAY_UNAVAILABLE` result means the fiber-gateway service did not answer or rejected the API's token.

Each Administration section has a page in `web/src/pages/admin/`; see the [section index](../web/src/pages/admin/README.md).

AI & SMTP provides a shared vLLM reasoning mode: provider default, enabled, or disabled. It also provides per-brief Inherit/Enable/Disable choices for Global, Unified, Internal, Resource Readiness, Infrastructure Stability, and Regional Grid executive, selected-day, and hazard briefs. Inherit uses the shared mode.

The page shows results in toasts. Destructive actions require confirmation; the most destructive actions also require the user to type a word.

Backup & Restore saves its active restore ID in `localStorage`. It reopens when the user returns to Administration and resumes `/restore-status` polling after navigation or reload. A separate global host checks the public active-restore endpoint on page load, on window focus, and after an API call returns `restore_in_progress`. It polls only while a restore is active and shows a persistent maintenance toast on every route, including login.

## Shared components and state

- Branding is loaded from the public `GET /system/branding` endpoint so the auth shell can render before login. Names, logos, curated icons/labels, and brand colors feed the shell and report-print documents; theme palettes and risk/status colors remain independent. Missing/unavailable settings fall back to `DEFAULT_BRANDING`.
- `Layout` opens the [`CommandPalette`](../web/src/components/CommandPalette.md) quick-open search (pages, their tabs, and starred views) with Ctrl+K or Cmd+K. Tab lists and their grant rules live in [`utils/pageTabs.ts`](../web/src/utils/pageTabs.md), shared by the pages and the palette.
- `Layout` has a **Starred** sidebar group for pages and tabs the user stars from the header (saved on the account through `POST /auth/update-favorites`).
- `Layout` filters sidebar links by page permission and shows the individual-account recovery reminder as a toast. Display accounts are exempt.
- Notifications use toasts (`utils/toast.ts`, `components/ui/Toaster.tsx`): permission denials, restore maintenance, the recovery reminder, critical AIOps alerts, and form results on redesigned pages. Pages awaiting the redesign still use browser `alert()` for results.
- `MapContainer` waits for a non-zero size using `ResizeObserver`. Its **window-fill** view uses CSS positioning; it does not call the browser Fullscreen API. `ConusMap` resizes its renderer when the map element changes size and moves the shared MapLibre instance to the page's `initialViewState` on mount. It provides zoom-in, zoom-out, and reset-view buttons. Compact facility, Atmos, and radar maps use a responsive 2:1 frame with minimum and maximum heights.
- The Appearance section of Account settings offers 22 themes, stores the choice in localStorage, and posts it to the signed-in account. Themes change colors only (never fonts), so switching does not shift layout. `ThemeSync` applies the saved account theme after user refresh.
- `MarkdownContent` renders report, brief, and detection-package Markdown (headings, paragraphs, lists, quotes, tables, fenced code, emphasis, inline code, and safe links) without rendering raw HTML. Its parser also renders the Regional Grid SitRep brief for email.
- When `ai_enabled: false` in `GET /system/status`, `useIntegrations` disables AI actions and shows the tooltip **AI is disabled.** Empty AI content areas show `AiOffState` for dashboard and handoff briefs, readiness briefs, Regional Grid briefings, Daily Fusion, Report Builder, and article BLUF. Existing content remains visible.
- When `email_enabled: false`, the page disables send buttons for briefs, Regional Grid sitreps, report email, AIOps tickets, and Operational Email. A tooltip names the setting to check. Users can still save Operational Email schedules.
- When status is unknown (`null`), these actions remain enabled. [`useSystemStatus`](../web/src/hooks/useSystemStatus.md) provides both status values.
- Zustand's `useAppStore` holds the latest dashboard push payload, socket state, investigating-site list, and outbound message callback. TanStack Query holds endpoint data and is invalidated/merged by the WebSocket hook.

`useAIOpsWebSocket` uses `ws`/`wss` on the current browser host and places the opaque token in the query string because the browser WebSocket API cannot attach a custom Authorization header. It reconnects with capped exponential backoff unless the server closes with policy code 1008. It handles `dashboard_update`, `INVESTIGATING_UPDATE`, and `RCA_UPDATE`; newly observed CRITICAL/HIGH IDs can trigger browser notifications.

## Timezone and themes

`web/src/utils/timezone.ts` treats server date strings without an explicit offset as UTC and formats in `America/Chicago`. Theme variables live in `styles/theme.css` and `themes/themes.css`; `standard` uses the base palette. Styling uses Tailwind CSS v4 through `@tailwindcss/vite`: [`styles/index.css`](../web/src/styles/index.md) enables Tailwind's reset and maps the theme variables to Tailwind colors (`bg-card`, `text-fg-muted`, `border-line`, `text-accent-blue`, ...) so utilities follow the theme selector. There are no global element styles. Redesigned pages use `PageShell` and the shared components in [`components/ui/`](../web/src/components/ui/README.md); in development, `#/ui-kit` renders all of them.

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
