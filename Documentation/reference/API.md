# NOC Intelligence Fusion Center — API Reference

Main Compose base URL: `http://localhost:8101/api/v1`
Main Compose WebSocket: `ws://localhost:8101/ws`
Main Compose OpenAPI schema: `http://localhost:8101/openapi/v1.json`

The `dev` branch publishes the same C# API on host port `8102`.

The active C# OpenAPI schema is generated from the currently registered MVC controllers at `/openapi/v1.json`. The historical Python comparison was a one-time conversion check; its comparator was removed with the Python tooling. See [`README_DEV_C.md`](../../README_DEV_C.md) for conversion history and [`CODE_REFERENCE.md`](../engineering/CODE_REFERENCE.md) for the source map.

## Authentication

The API installs session authentication for `/api/v1/*`. Login, invitation validation/registration, password-reset request/completion, recovery-email verification, and the Microsoft SSO endpoints are public. Protected routes require `Authorization: Bearer <session-token>`; query-string tokens are rejected. Sessions expire 24 hours after sign-in. Route dependencies enforce page, tab, action, role, and site-type permissions.

401 responses mean the session is missing, invalid, revoked, or belongs to an inactive account; 403 responses preserve the session and return a structured permission error, for example `detail.code = "permission_denied"` with the missing `permission`. Site-scope denials use `detail.code = "site_scope_denied"`. Request binding/validation failures return HTTP 422 with a FastAPI-style `detail` error list.

### GET /health and GET /ready

These unauthenticated checks are mounted outside `/api/v1`. `/health` reports process liveness. `/ready` checks database readiness and returns `503` if the database cannot be queried.

The C# API groups its operations into feature-scoped MVC controllers covering identity/recovery, settings, threat/regional data, dashboards/AIOps, reporting/email, Operational Email, Fiber Incident Console, backup/restore, and diagnostics. See [`CODE_REFERENCE.md`](../engineering/CODE_REFERENCE.md) and [`src/NocIfc.Api/`](../src/NocIfc.Api) for the controller and per-file references.

### POST /auth/login

Request body:
```json
{"username": "admin", "password": "<value configured in DEFAULT_ADMIN_PASSWORD>"}
```
Response (200):
```json
{"user": {"id": 1, "username": "admin", ...}, "token": "<43-character random token>"}
```

When failed-login alerts are enabled in Settings > Application Settings, validly configured failed credentials are counted across users. Reaching the configured threshold in its 1–60 minute window claims one alert and queues a background email. Login failures return the generic `401` body `{detail:{code:"invalid_credentials",message:"Invalid credentials"}}`. More than 10 login requests per minute from one client IP return `429` with `{detail:{code:"rate_limited",message}}`.

### Microsoft Entra sign-in

Microsoft SSO is optional. Configure it under **Settings > Administration > Auth**, or provide `MICROSOFT_ENTRA_TENANT_ID`, `MICROSOFT_ENTRA_CLIENT_ID`, `MICROSOFT_ENTRA_CLIENT_SECRET`, and `MICROSOFT_ENTRA_REDIRECT_URI` together as environment fallbacks. Saved Auth settings override environment values until reset. The redirect URI must exactly match the single-tenant app registration and end in `/api/v1/auth/microsoft/callback`; production uses HTTPS. The API reads settings at startup, so changes require an API restart. If no complete configuration is enabled, local sign-in stays available and the Microsoft button is hidden. The client secret is never returned by the settings API; database-managed secrets are stored with the IFC SQLite settings and are not field-encrypted.

- `GET /settings/auth/microsoft` — requires `page.admin` and `tab.admin.auth`; returns safe configuration fields, source, and a configured-secret flag.
- `POST /admin/auth/microsoft` — requires `page.admin`, `tab.admin.auth`, and `settings.auth.manage`; saves validated settings, accepts a blank secret to keep the current value, supports explicit secret clearing, or removes the database override to return to environment settings. The response sets `restart_required` when the saved values differ from the API's startup configuration.

- `GET /auth/microsoft/status` — public `{enabled}` capability check for the sign-in page.
- `GET /auth/microsoft/start` — starts the Entra authorization-code flow with state, nonce, and PKCE; redirects to Microsoft.
- `POST /auth/microsoft/exchange` — public body `{code}`. Redeems a linked identity's five-minute, single-use handoff code and returns the same `{user, token}` response as local login.
- `POST /auth/microsoft/link` — public body `{code, username, password}`. For an unlinked Entra identity, confirms an existing active NOC account's local password, records the tenant/object-ID link, and returns a database-backed session. A flow allows at most five failed link attempts.

Only the validated Entra `tid` and `oid` claims identify the Microsoft account. Email claims do not match or create NOC users. Linking is one-to-one, recorded in the account audit log, and does not change locally assigned roles or permissions. Handoff codes and browser-binding proofs are stored as hashes. The SPA receives the code in the URL fragment (not the callback HTTP request); the matching proof is delivered only in a five-minute, host-only, HttpOnly, SameSite=Strict cookie. Both are required to exchange or link, so a copied callback URL cannot sign another browser into the account. Invalid or expired exchange/link requests return a generic `400`; more than 10 sign-in-start, exchange, or link requests per minute from one client IP return `429`.

### GET /auth/register/validate?token=

Public invitation validation. Returns the pending invitation details or `400` for an invalid, expired, used, or revoked token.

### POST /auth/register

Public body: `{token, password, full_name, job_title, contact_info, default_shift, theme}`. Password must be at least 12 characters. Completes the email-bound invitation and returns the public user object plus a new database-backed session token.

### GET /auth/me

Returns the authenticated user object. Send `Authorization: Bearer <session-token>`. Access fields: `roles` (assigned role names), `permissions` (effective permission IDs; administrators receive every catalog ID including `system.admin`), and `allowed_site_types`. The login and registration responses use the same user shape. A `system.admin` session that sends `X-Shadow-Roles` gets the shadowed roles and grants with `shadow: true` (see [role shadowing](../administration/PERMISSIONS.md#role-shadowing-preview)); the header applies to every API route and is ignored for other sessions.

### POST /auth/logout

Revokes the authenticated session used for the request.

### POST /auth/update-profile

Body: `{full_name, job_title, contact_info, default_shift, old_password, new_password}`. The user identity comes from the authenticated session.

Returns `{"status": "ok", "message": "..."}`

### POST /auth/update-theme

Authenticated body: `{"theme":"<supported theme name>"}`. Updates the current user's theme; invalid theme names return `400`.

### POST /auth/update-clock-format

Authenticated body: `{"clock_24h": true}`. Saves the current user's starting status-bar clock format (`false` is 12-hour, the default). `GET /auth/me` and login return it as `clock_24h`.

### POST /auth/update-favorites

Authenticated body: `{"favorites": [{"to": "/regional-grid?tab=hazards", "path": "/regional-grid", "tab": "Hazards"}]}`. Replaces the current user's sidebar **Starred** list, in order. `path` must be an app route (`/…`, not `//…`, no `?` or `#`, at most 100 characters); `to` must equal `path` or be `path?…` (at most 300); `tab` is optional (at most 100). At most 50 entries, no duplicate `to`. Invalid input returns 400 and leaves the saved list unchanged. `GET /auth/me` and login return the list as `favorites` (empty when none are saved).

### POST /auth/request-recovery-email

Authenticated users submit `{ "email": "person@example.com" }`. The address remains pending until a user administrator approves the request and the user verifies mailbox ownership.

### POST /auth/resend-recovery-email-verification

Authenticated users can request a replacement verification message for their pending recovery address. A non-pending request or resend during the five-minute cooldown returns `409`.

### POST /auth/request-password-reset

Public body: `{ "identifier": "username-or-approved-email" }`. Always returns a generic accepted response. Matching requests are placed in the user-administrator review queue; an approved request sends a one-hour, single-use reset link to the verified recovery email. Rate limits are 10 requests per source IP/hour and 5 per normalized identifier/hour; a matching pending request less than 30 minutes old is reused.

### POST /auth/reset-password

Public body: `{ "token": "...", "new_password": "..." }`. Requires at least 12 characters. Successful reset revokes all existing sessions; reset tokens are hashed, expiring, and single-use.

### GET /auth/verify-recovery-email?token=

Verifies an administrator-approved pending recovery-email change.

## Permission Catalog (`/permissions`)

### GET /permissions/catalog

Returns the canonical page, tab, action, and description catalog to any authenticated caller. The Users & Roles UI loads it for role editors; role-write endpoints enforce `identity.roles.manage` separately.

## Audit Log (`/audit-log`)

- `POST /audit-log/access` — authenticated SPA access event. Body: `{page, route, tab_id, tab_label, tab_permission}`; nullable tab fields are omitted for pages without tabs. The server validates that the route matches the catalog page and that the caller may open the page and any separately permissioned tab, then records `page_viewed` with the authenticated actor. Invalid route/tab data returns **422**; missing page/tab permission returns structured **403**.
- `GET /audit-log?before_id=&limit=100&category=&actor_user_id=` — requires `page.admin` and `tab.admin.audit-log`; `system.admin` holders receive the normal override. Returns `{events, next_before_id}` newest first, including actor/subject identity and structured event details. `limit` is 1–200; `before_id` is the event ID cursor returned for loading older records. `category` may repeat and keeps events in any listed category; omitted means all. Categories match event-type prefixes (`AuditLogFilter.CategoryPrefixes`): `page_views` (`page_viewed`), `email` (`operational_email_`), `resources` (`resource_`), `settings` (scheduler, operational settings/integrations, facility, asset, and email-contact/network-order directory events), and `account`, which is every other type, so new event types are never hidden. `actor_user_id` keeps one actor's events. An unknown category or non-positive ID returns **422**.

The tab displays SPA-reported page/sub-tab navigation events together with existing account, recovery, resource, settings, and Operational Email change events from `account_audit_events`. Navigation telemetry records route/tab changes, not each underlying polling/API read; the actor identity always comes from the authenticated session.

## User Administration (`/user-admin`)

User-management routes require `page.admin`, `tab.admin.users`, and `identity.users.manage`; role editing requires `identity.roles.manage`; reset review and recovery-email approval have separate permissions. Holders of `system.admin` have every permission.

- `GET /user-admin/users` — directory data including `roles` (all assigned role names), account type, email/recovery status, active state, last sign-in, last activity, and `protected` (holds an elevated role; only `system.admin` may change it). Open to `identity.users.manage` or any area moderator permission; moderators receive no email, contact, or activity fields (`email_status: "hidden"`).
- `GET /user-admin/roles` — roles the caller may assign (user administrators: every non-elevated role; area moderators: their area's roles within their own access).
- `GET /user-admin/site-types` — current site-type choices; requires `identity.roles.manage`.
- `POST /user-admin/display-accounts` — email-optional display account with administrator-selected password and role.
- `POST /user-admin/invitations` — email-required individual invitation delivered to that address.
- `GET /user-admin/invitations`, `POST /user-admin/invitations/{invite_id}/resend`, and `DELETE /user-admin/invitations/{invite_id}` — manage pending invitations.
- `PUT /user-admin/users/{username}/profile`
- `PUT /user-admin/users/{username}/roles` — open to `identity.users.manage` or any area moderator permission; only added and removed roles are authorized (see [Permissions](../administration/PERMISSIONS.md#feature-areas-and-moderators)). Body `{roles:[...]}` (up to 32 names) replaces the user's role assignments, revokes their sessions, and audits the roles added and removed (`user_role_changed`).
- `PATCH /user-admin/users/{username}/status`
- `PATCH /user-admin/users/{username}/account-type`
- `POST /user-admin/users/{username}/administrator-reset` — delegated managers may reset display accounts; only `system.admin` holders may perform assisted resets for individual accounts, including email-less individuals.
- `POST /user-admin/users/{username}/revoke-sessions`
- `GET /user-admin/recovery-requests` and `POST /user-admin/recovery-requests/{request_id}/decision` — decision body `{approve, reason}`.
- `GET /user-admin/email-change-requests` and `POST /user-admin/email-change-requests/{request_id}/decision` — decision body `{approve, reason}`.
- `GET /user-admin/role-definitions`, `POST /user-admin/roles`, and `PUT /user-admin/roles/{name}` — require `identity.roles.manage` in addition to the router-level page/tab grants. Body `{name, permissions:[ids], site_types:[...]}`; responses add `unknown_permissions` (stored IDs the catalog no longer has, which are preserved). Creations and updates are audited (`role_created`, `role_updated`) with the permissions added and removed.
- `DELETE /user-admin/roles/{name}` — requires `identity.roles.delete`. On success, returns `{status:"deleted"}`. The API audits the deletion as `role_deleted` with the removed permissions.
  - Returns `404` for an unknown role.
  - Returns `400` for a built-in role (`admin`, `analyst`, `viewer`, `user-admin`).
  - Returns `409` while users are assigned to the role or a pending invitation names it. Reassign users or revoke the invitation first.
  - Returns `403` when a non-administrator targets a role that holds `system.admin`.

Role editors without `system.admin`:

- can grant only permission IDs and site types they hold;
- cannot grant `system.admin`, edit a role that holds it, or assign an elevated role;
- must add permission IDs and site types that exist in the current catalog.

Editors can keep or remove stored IDs that are no longer in the catalog. A role edit, role reassignment, or account deactivation that would leave no active `system.admin` holder returns `409 {detail, code:"last_administrator"}`.

A denied request returns `403 {detail:{code:"permission_denied", scope, permission, label, message}}`, where `permission` is the missing ID (or IDs joined by ` or `) and `label` its display text.

## Dashboard Endpoints (/dashboard)

### GET /dashboard/infrastructure-stability

Requires `tab.dashboards.infrastructure`. Returns `{history_days: 30, metrics: [...]}` for metrics with imported samples from the last 30 Central calendar days. Metrics are ordered `swf`, `gt`, `datacenter`, `backbone`.

Each metric contains `id`, `current`, `latest_at`, `daily`, `devices`, and `lowest`:

- `current` and each daily `values` object contain `availability`, `response_time_ms`, `packet_loss`, and `percent_down`.
- `current` covers the 24 hours ending at the metric's newest sample. `latest_at` is UTC.
- `daily` contains one Central calendar day per entry, oldest first. Each `day` is `YYYY-MM-DD`.
- The server first averages each hour across its devices, then averages the hours equally.
- Availability, packet loss, and percent down are percentages. Response time is in milliseconds. Values are unrounded.
- A value is `null` when the source report has no such column. Only G&T and Data Center reports have response time, packet loss, and percent down.
- `devices` counts devices that reported in the 24-hour window.
- `lowest` contains up to 10 devices with availability below 100% in that window, ordered from lowest availability. Each item contains `{node, interface, description, site, hours, availability, response_time_ms, packet_loss, percent_down, lowest_availability, lowest_at}`. Node-level tables leave `interface` and `description` empty. `site` is the AIOps site from the node's latest mapped SolarWinds alert, or `null`.

### POST /dashboard/infrastructure-stability/import

Requires the Infrastructure tab and `reports.infrastructure.import`. Send a multipart `file` containing the SolarWinds **Stability over last 24 Hours** report as `.xlsx`. The file limit is 20 MB.

Each worksheet must have a title matching one metric: SWF, G&T, Data Center, or Network Backbone. Its header must include:

- `Timestamp`;
- `Availability`;
- a device name in `Caption`, or `Full Name` formatted as `Node - Interface · Description`;
- optional `Average Response Time`, `% Packet Loss`, and `Percent Down` columns.

Timestamps are interpreted as Central wall time. The server validates every row before writing. It then uses one transaction to insert hourly samples, replace samples for the same device and hour, and delete samples older than 90 days.

Returns `{samples, devices, metrics}`. The server returns 422 with `detail` if the workbook or a row is invalid. Examples include an unknown worksheet, missing device column, blank device name, unreadable timestamp, percentage outside 0–100, or negative response time.

### POST /dashboard/infrastructure-stability/brief and GET /dashboard/infrastructure-stability/brief-status?generation_id=
Requires the Infrastructure tab and `reports.generate` to start; the status route requires the Infrastructure tab. POST has no body and starts a restore-aware background generation, returning `{status:"started", generation_id}`. Poll status for `{stage, message, total_items, processed_items, percent, error, llm_usage, brief, generated_at}` or `{"status":"unknown"}`. The final brief and UTC generation time appear only at completion. Results and progress are process-local, not written to the database; status is visible only to the same user with the same current source/site/role scope who started the run.

The configured LLM receives the complete stability data directly during final synthesis. It receives 24-hour averages, device counts, hourly averages, up to 10 lowest-availability devices with their AIOps site and lowest hour, and daily averages in Central time. Stability metrics do not pass through map/reduce summaries.

Optional response-time, packet-loss, and percent-down values are sent only when the source report has those columns. The model uses the data for analysis. The brief reports qualitative findings; it does not show raw metric values, hourly or daily rows, or per-device measurement tables. The Area Assessment must cover every area with imported data. If the model omits an area or copies raw measurements, the API replaces that section with a qualitative availability assessment. Generation fails rather than truncating if the complete source data and reduced evidence do not fit the safe prompt budget.

The status response reports live stages and counts. `llm_usage` contains the provider/model, completion-call count, provider-reported prompt/completion/total tokens, optional reasoning and cached-prompt token counts, cache-bypass state, and last finish reason. Token counts are `null` when the provider does not report them. The API never returns reasoning text. Manual runs bypass the completion cache.

The brief may use these additional records:

- SolarWinds alerts and current maintenance flags, when the caller has `tab.aiops-rca.board` and the AIOps page. Results are limited to the caller's site types unless the caller is an administrator.
- Fiber Incident Console incidents, when the caller has `page.fiber-incidents`.
- NWS alerts, when the caller has `tab.regional-grid.alerts` and the Regional Grid page.
- Operational Emails sent from 14 days before the stability window through its end, when the caller has `page.operational-email`. Contact and circuit fields are excluded.
- Shift logs written during the window, when the caller has `page.shift-logbook` and `tab.shift-logbook.history`. The caller sees only their roles unless they have `logbook.roles.all`. Shift logs may corroborate system records but are never cited or shown in the brief.

If AI is disabled or all usable inputs are absent, progress ends in `error`. Usable inputs include stability data from the last 30 Central days, imported change requests, or MOPs in range. Failed or empty model responses also produce `error`; the status retains the latest token-usage snapshot.

### GET /dashboard/infrastructure-changes
Requires `tab.dashboards.infrastructure`. Returns `{imported_at, changes: [{display_id, summary, status, risk_level, start_at, end_at}]}`: the last imported Helix change calendar, highest risk first, then by Display ID. `start_at`/`end_at` are the scheduled window in UTC, or null when the export had no dates. `imported_at` (UTC) is null before the first import.

### POST /dashboard/infrastructure-changes/import
Requires the Infrastructure tab and `reports.infrastructure.import`. Multipart `file`: the Helix change calendar exported as UTF-8 `.csv`, at most 2 MB and 5,000 change requests. The header row must name `Display ID`, `Summary`, `Status`, and `Risk Level` (any order, case-insensitive); `Start date` and `End date` (for example `Dec 21, 2026, 12:00 PM`, read as Central wall time) are stored when present, and other columns are ignored. Display ID must be `CRQ` and 12 digits; Risk Level must be `Risk Level 1` through `Risk Level 5`; Summary (at most 1,000 characters) and Status (at most 100) are required; an End date before its Start date is rejected. A change listed more than once keeps its first row. Every row is validated, then the stored calendar is replaced in one transaction. Returns `{changes}` (the count); a bad file or row returns 422 with `detail` naming the row.

### GET /dashboard/infrastructure-mops
Requires `tab.dashboards.infrastructure`. Returns `{mops: [{id, work_orders, summary, level, date, description, created_by, created_at, source_email_id}]}`, newest `date` first (at most 500). `date` is the Central calendar date `YYYY-MM-DD`; `created_at` is UTC.

### POST /dashboard/infrastructure-mops
Requires the Infrastructure tab and `reports.infrastructure.import`. JSON `{work_orders, summary, level, date, description, source_email_id?}`, all but `source_email_id` required: work orders at most 500 characters, summary at most 1,000, description at most 4,000, `level` `Low`, `Medium`, or `High` (case-insensitive), and `date` `YYYY-MM-DD` between 2000 and 2100. Returns 201 with the saved MOP (`created_by` is the caller's username); invalid fields return 422 with `detail`. `source_email_id` links the MOP to the Fiber Maintenance Notification it was suggested from; a second MOP from the same email returns 409 with `detail`.

### GET /dashboard/infrastructure-mops/suggestions

Requires the Infrastructure tab, `reports.infrastructure.import`, and `page.operational-email`. Returns up to 20 draft suggestions from Fiber Maintenance Notifications created in the last 60 days. Eligible messages are sent, partially sent, sending, or scheduled. The endpoint returns one item per company fan-out group, never a BCC copy. It excludes messages already used to create an MOP and messages whose maintenance start is more than seven days past.

Each suggestion contains `{email_id, status, subject, sent_at, scheduled_at, work_orders, summary, level, date, description}`:

- `work_orders` comes from the ticket/change reference.
- `summary` comes from the ticket title, then planned work, then the subject.
- `level` comes from Risk. `None` maps to Low; an unknown value maps to `null`.
- `date` comes from the maintenance start, or the scheduled send if the start cannot be parsed. It is `null` if neither can be parsed.
- `description` combines planned work, the maintenance window, disruption, MOP type, and expected impact.

Suggestions do not include contacts or circuit lists. The endpoint does not save a suggestion; the caller must post it to create an MOP.

### DELETE /dashboard/infrastructure-mops/{id}
Requires the Infrastructure tab and `reports.infrastructure.import`. Returns 204, or 404 with `detail` when no MOP has that id.

### GET /dashboard/metrics
Returns counts: scored HIGH/CRITICAL articles (24h), active CISA KEVs (remediation due date today or later), active hazards, unresolved cloud outages.

### GET /dashboard/metric-history
Hourly history of the four `/dashboard/metrics` values for the Operational trendlines, oldest first: `[{hour, rss_count, cve_count, hazard_count, cloud_count}]`, where `hour` is the UTC hour start (ISO 8601 with `Z`) and each count is the highest value recorded in that hour. `hours` (query, default 168, 1–720) sets the window; out of range returns 422. Needs `tab.dashboards.operational`. Hours the Worker did not sample are absent; rows are kept for 30 days.

### GET /dashboard/pinned-articles
All pinned articles, newest first.

### GET /dashboard/live-articles?limit=15
`scored` HIGH/CRITICAL articles (effective score >= 50) from last 24h, ordered by score descending.

### GET /dashboard/hazards?limit=15

### GET /dashboard/threat-trends?days=14
Historical DailyThreatScore records.

### GET /dashboard/internal-risk
Latest InternalRiskSnapshot with deserialized JSON data and an `assessment` (`scope`, `score`, `level`, `status`, `asOf`, `evidence`, `components`, and `adjustments`). Missing/stale data is `unavailable` or `partial`, not a zero-risk score.

### GET /dashboard/internal-risk/history?days=28

### GET /dashboard/executive-intel
Returns executive grid intel plus `cyber_assessment`, `physical_assessment`, and `overall_assessment`. Each assessment contains the calculated CIS score/level, `complete`/`partial`/`unavailable` status, as-of time, bounded evidence, C/L components, and applied adjustments. The overall level is the more severe available cyber/physical level; unavailable inputs are not represented as zero risk.

### POST /dashboard/generate-internal-risk
Generates and saves a new InternalRiskSnapshot.

### POST /dashboard/generate-unified-brief
Spawns background thread to generate Unified Risk Brief. Returns `{"status": "started", "generation_id": "uuid"}`.

### GET /dashboard/brief-generation-status?generation_id=
Returns progress: `{stage, message, total_items, processed_items, percent}` or `{"status": "unknown"}`.
Stage values: starting, gathering, cyber_map, phys_map, synthesizing, complete, error.

### POST /dashboard/generate-global-brief and GET /dashboard/global-brief-generation-status?generation_id=

Starts the US critical-infrastructure brief asynchronously and returns a generation ID. Manually started runs bypass the six-hour completion cache; scheduled runs continue to use it. The status endpoint returns its progress record or `{"status": "unknown"}`. When provider calls have run, the record includes `llm_usage`: provider/model, completion-call count, reported prompt/completion/total tokens, optional reasoning and cached-prompt token counts, cache-bypass state, and the last finish reason. Token counts are provider-reported and may be null; reasoning text is not returned. The Infrastructure Stability brief uses the same generation/progress contract and token-usage fields.

### POST /dashboard/generate-internal-brief and GET /dashboard/internal-brief-generation-status?generation_id=

Starts the internal asset-risk brief asynchronously and returns a generation ID. The status endpoint returns its progress record or `{"status": "unknown"}`. Every asset-correlation map batch and final synthesis must succeed; failures report an error and leave the last successful brief unchanged. Previously saved failure/skeleton notices are hidden from dashboard reads and rejected by the internal-brief broadcast endpoint.

### GET /dashboard/briefs
Returns only saved dashboard briefs whose tabs the caller is allowed to view. Recognized internal-risk batch-failure/skeleton text from older generations is withheld with its timestamp.

### POST /dashboard/generate-rolling-summary

### POST /dashboard/generate-scoring-rationale
Body: `{intel_data...}`

### Article actions

The three article routes below accept either the Global Dashboards page with `tab.dashboards.operational` or the Threat Telemetry page with `tab.threat-telemetry.rss`, so both the Dashboard and Threat Telemetry can use them.

### POST /dashboard/articles/toggle-pin?article_id=
Requires `threat.articles.pin`.

### POST /dashboard/articles/boost-score?article_id=&amount=15
Requires `threat.articles.boost`.

### POST /dashboard/articles/generate-bluf?article_id=
Requires `ai.functions.trigger`. Generates an AI BLUF summary for an article.

## Threat Endpoints (/threat)

### GET /threat/cves?limit=50&days_back=30

### GET /threat/cloud-outages?active_only=true&days_back=7

Requires `Tab: Threat Telemetry -> Cloud Services`. Returns U.S.-scoped provider status rows updated within `days_back` (1–90, else 422), plus maintenance whose window has not ended however long ago it was posted; `active_only` keeps unresolved rows. The sync filters all providers to explicit U.S. region/location evidence and periodically removes stored out-of-scope rows and exact duplicates. Each row has `id, provider, service, title, description, link, is_resolved, updated_at, external_id, status_code, is_maintenance, window_start, window_end, maintenance_status`. Window times are UTC (null when the notice states none). `maintenance_status` is `planned`, `in_progress`, or `completed` for maintenance and null for incidents. Maintenance is not an incident: the dashboard count, AIOps context, SitRep, Daily Fusion report, and brief inputs leave it out.

### GET /threat/microsoft-365-status

Requires `tab.threat-telemetry.cloud`. Returns public-feed freshness plus incident status for Outlook/Exchange Online, Teams, SharePoint, OneDrive, Microsoft 365 Apps, Admin Center, Entra ID, Defender, and Power Platform. A service without a matching active notice is labeled “No active incident reported”; this is not a tenant-specific connectivity check.

### GET /threat/cloud-provider-config

Requires `tab.threat-telemetry.cloud`. Returns `{"sap_configured": bool}`: whether an SAP tenant status feed is configured. The URL itself is returned only by the integration settings endpoint.

### GET /threat/crime-incidents?hours_back=24&max_distance=1.0

### GET /threat/articles?category=live&cat_filter=All&page=1&page_size=20&search_term=&min_score=0
Returns `{items, total, total_pages, page}`.
Category enum: live, pinned, low, search, unscored. Each item includes `score_assessment` with the automated score, manual boost, preserved legacy score, priority band, status, confidence, source quality, method version/time, and factor explanations. `score` remains the effective score.

### GET /threat/articles/{article_id}

Returns the selected article detail. When no article exists, the handler currently returns `{"error":"Article not found"}`.

### POST /threat/fetch-feeds
Manually triggers RSS feed fetch cycle.

### POST /threat/sync-cisa-kev

### POST /threat/sync-cloud-status

### POST /threat/fetch-crime-data

## Keyword Analysis Endpoints (`/keyword-analysis`)

All keyword-analysis endpoints require the exact page permission `Keyword Analysis`. `POST /keyword-analysis/recategorize` also requires `ai.functions.trigger`. The C# implementation on `dev` reads persisted SQLite analytics through `KeywordAnalysisController`; recategorization uses the shared C# article categorizer.

### GET /keyword-analysis/overview

Returns total keyword and article counts, average/minimum/maximum weights, used/unused keyword counts, and article match counts.

### GET /keyword-analysis/keyword-stats?sort_by=trigger_count&order=desc&search=&limit=100

Returns each matching keyword with configured weight, trigger count, and calculated score contribution. `sort_by` accepts `weight`, `trigger_count`, or `avg_score_contribution`.

### GET /keyword-analysis/category-distribution?days=0

Returns article counts, percentages, and average scores by category. `days=0` includes all stored articles.

### GET /keyword-analysis/timeline?keyword=&days=30&interval=day

Returns total articles, matched articles, match rate, and average score grouped by day or week. `days=0` includes all stored articles, matching the frontend's All Time option.

### GET /keyword-analysis/keyword-articles?keyword=<word>&limit=50

Returns recent articles whose persisted `keywords_found` list contains the requested keyword.

### GET /keyword-analysis/score-distribution?days=0&bucket_size=10

Returns score buckets and the most common category in each bucket.

### GET /keyword-analysis/category-keyword-matrix?top_n=20

Returns category names, the most frequently occurring keywords, and their occurrence matrix.

### GET /keyword-analysis/category-details?category=<name>&days=0

Returns category totals, average score, top keywords, top sources, and recent matching articles.

### POST /keyword-analysis/recategorize

Re-runs the article categorizer against every stored article and returns `{status, total, changed}`. Requires `ai.functions.trigger`.

## Regional Endpoints (/regional)

### GET /regional/locations
Returns the monitored locations allowed by the authenticated user's site-type access.

### GET /regional/geojson
Returns cached GeoJSON layers plus active NWS event names and per-feed health metadata. Core `layers` names are `spc_day1`, `spc_day2`, `spc_day3`, `nws_ar`, `nws_oos`, `usgs_ar`, and `usgs_oos`. Detailed SPC layers are `spc_day1_tornado`, `spc_day1_hail`, `spc_day1_wind`, `spc_day1_tornado_hatch`, `spc_day1_hail_hatch`, `spc_day1_wind_hatch`, the corresponding six `spc_day2_*` layers, `spc_day3_probability`, and `spc_day3_significant_hatch`. `layers` is a comma-separated subset; `layers=summary` returns metadata/event names without geometry, and omitting `layers` preserves the original core-layer response. Optional `bbox=west,south,east,north` scopes geometries to the WGS84 viewport while retaining complete intersecting alert polygons. CAP-expired and not-yet-effective NWS messages are omitted from active layers.

### GET /regional/wildfires

Returns active wildfire incidents, reported perimeters, and recent FIRMS satellite-footprint polygons from the [WFCA Fire Map](https://wfca.com/fire-map/arkansas) GeoServer, independently of the regional weather-feed response. Satellite footprints are estimated detection areas, not reported fire perimeters. Data is limited to non-stale wildfires inside Arkansas plus a projected 50-mile buffer across Louisiana, Texas, Mississippi, Missouri, Oklahoma, and Tennessee; prescribed fires are excluded. Fires at or below one acre (and their perimeters and footprints) are omitted from this response and the map; proximity alerts for those small fires are still sent to sites within one mile. The service refreshes its in-memory cache every five minutes; optional `bbox` limits returned features to the current map viewport.

### POST /regional/compile-map
Body keys: `toggles`, `selected_events`, `map_df`, optional `include_analytics`, and optional `viewport_bounds=[west,south,east,north]`. The server reads only the cached feeds needed for selected layers; full analytics requests use the full operating region. Legacy raw feed keys remain accepted for compatibility.
Returns a 6-element array: `[layers, {}, diagnostics, toggled_affected_sites, master_affected_sites, analytics]`. Position 1 is an always-empty placeholder kept so the frontend can read the other positions by index.

### GET /regional/weather-prefs

### POST /regional/weather-prefs
Authenticated body is a JSON array of alert-type strings, for example `["Tornado Warning", "Severe Thunderstorm Warning"]`. The username is taken from the session.

### GET /regional/forecast?lat=34.8&lon=-92.2

Requires `tab.regional-grid.atmos`. `lat` and `lon` must be finite WGS84 numbers in `[-90,90]` and `[-180,180]`; invalid ranges return 422. Returns forecast periods or JSON `null` if the NWS point/forecast lookup is unavailable. Failed NWS lookups are logged and are not cached.

### GET /regional/outlook

Requires `tab.regional-grid.executive` or `tab.regional-grid.hazard`. The API resolves locations using the authenticated user's site-type access; clients cannot submit arbitrary sites or coordinates. Returns each authorized location's site type plus up to 14 NWS day/night periods spanning the seven-day point forecast, including forecast conditions, precipitation probability, temperature, and wind. Repeated coordinates are fetched once per request, with process-wide concurrency limited to six NWS lookups. The response reports per-site missing-coordinate, invalid-coordinate, and unavailable states so one failed lookup does not hide other sites; its overall status distinguishes `no_coordinates` from an unavailable NWS forecast. Successful provider results are cached for one hour.

The Executive and Hazard tabs also load SPC categorical, Day 1–2 tornado/hail/wind probability and significant-event layers, and Day 3 combined severe/significant-probability layers. The selected-day charts use point-in-polygon matches at authorized site coordinates; counts are not facility-impact estimates or facility-specific probabilities. Day 1–2 significant-event hatching marks at least a 10% probability within 25 miles for an EF2+ tornado, hail at least 2 inches, or wind gusts at least 74 mph. Day 3 uses a combined severe product, not separate peril probabilities. Links to SPC Days 4–8, SPC fire-weather outlooks, and WPC rainfall products are broader national context and are not intersected with site coordinates. Wildfire and USGS earthquake records remain current observations, not predictions.

### POST /llm/forecast-day-brief

Body: `{date: "YYYY-MM-DD", forecast_data}`. Requires the Regional Grid page, Executive tab, and `reports.generate`. Generates a structured Markdown selected-day brief from bounded NWS/SPC metrics. When site-type breakdowns are present (up to 20), they define the report scope; aggregate metrics are limited to those selected types, and the brief analyzes each by its exact type name. Without a type selection, metrics cover all authorized site types. The brief focuses on forecast coverage, precipitation, forecast-text condition mentions, and SPC context—not temperature ranges—and distinguishes feed gaps from empty outlook matches. `forecast_data` must be a JSON object no larger than 50,000 characters. Validated forecast data is enclosed in an untrusted evidence block before prompting; SPC probabilities and hatch matches are situational-awareness context, not facility-specific odds. The saved Regional Grid reasoning override applies to this request. It requests the provider's maximum output (16,384-token fallback when unavailable), bounded by the actual prompt's remaining context; the adapter stitches output continuations. Invalid requests return 422; remaining provider errors or empty output return 502. Nonempty output still truncated after continuation returns with an explicit partial-brief warning.

### GET /regional/weather-alerts-log

### GET /regional/site-types
Merges default site types with DB `loc_type` values.

### POST /regional/sync-hazards
Manually triggers one centralized NWS alert poll and the slower regional hazard jobs, then clears derived caches. The response includes per-feed results; HTTP 502 indicates at least one provider failed. An NWS request inside the last 60 seconds or an active provider `Retry-After` window is reported as deferred without making another upstream request.

## Shared Map Endpoints (/maps)

### GET /maps/high-alert-weather-warnings

Requires any page used by a map: Threat Telemetry, Regional Grid, AIOps RCA, Resource Allocation, or Settings & Admin. Returns a GeoJSON FeatureCollection of current Tornado Warning, Severe Thunderstorm Warning, Tornado Watch, and Severe Thunderstorm Watch polygons across Arkansas and the 50-mile border corridor. Missing CAP geometry is reconstructed from county geocodes. The shared `ConusMap` overlay refreshes every 30 seconds and splits features by `properties.event` (ending in `Warning` or `Watch`) for the map's **Show warnings** and **Show watches** toggles.

## RCA Endpoints (/rca)

Every route requires the `AIOps RCA` page permission. Endpoints additionally require the tab and action grants listed below; site-scoped operations validate the caller's site-type access.

### GET /rca/dashboard
Requires the Active Board tab. Returns alerts, events, grid, locations, site-scoped investigation state, and per-site unresolved-alert counts. The health counts include acknowledged alerts so the map does not show a still-unresolved outage as clear.

### POST /rca/investigate
Requires: `tab.aiops-rca.board` and `aiops.tickets.dispatch`.
Body: `{site, is_investigating}`

### POST /rca/needs-dispatch
Requires `tab.aiops-rca.board` and `aiops.tickets.dispatch`. Body: `{site, needs_dispatch}`. Applies or clears the persisted Needs Dispatch state on the site's active, uncorrelated alerts; setting it requires at least one active alert.

### POST /rca/analyze
Requires `tab.aiops-rca.board` or `tab.aiops-rca.predictive`, and `aiops.rca.run`. Runs EnterpriseAIOpsEngine analysis on the caller's site-scoped alert set and returns scoped clusters, fleet events, and root causes. The global 60-day chronic-insight aggregate is included only for callers with access to all current site types.

### POST /rca/acknowledge
Body: `[alert_id, ...]`. Requires `tab.aiops-rca.board` and `aiops.alerts.acknowledge`; the normal bearer session authorizes the request and the backend checks site scope.

### POST /rca/dispatch
Requires `tab.aiops-rca.board` and `aiops.tickets.dispatch`. Body: `{alert_ids, is_dispatched}`; the server checks that all affected alerts are in the caller's site scope.

### POST /rca/site-maintenance
Requires `tab.aiops-rca.board` and `aiops.maintenance.manage`. Body: `{site_name, is_maint, etr, reason}` with an explicit boolean `is_maint`; when enabling, `etr` is an ISO calendar date (`YYYY-MM-DD`). The server checks site scope. Clearing maintenance also clears the stored ETR and reason.

### POST /rca/generate-ticket
Requires the Active Board tab and `aiops.tickets.dispatch`. Body: `{site, priority, patient_zero, root_cause, cluster}`. Returns generated ticket text after site-scope validation.

### POST /rca/send-ticket
Requires the Active Board tab and `aiops.tickets.dispatch`. Body: `{site, ticket_text, alert_ids, priority, district, sla}`; validates site and alert scope, then sends to the configured Remedyforce ticket email (Settings > Application Settings > Notification destinations). A client-supplied `recipient` is ignored; an unset ticket email returns `status: "error"` without sending. The site is marked dispatched only after successful email delivery.

### GET /rca/sitrep
Requires the Global Correlation tab, report-generation action, and access to all site types. Returns the current generated global SITREP.

### POST /rca/sitrep
Body: `{action: "refresh_briefing" | "scoring_rationale" | "security_audit"}`. Each action has a separate report/AI/RCA action grant; scoring rationale and security audit also require access to all site types.

### POST /rca/clear-events
Requires the Settings & Admin page, `tab.admin.danger`, and `aiops.data.clear`. Deletes all timeline events. Administration -> Danger zone shows it to holders of `aiops.data.clear`.

### POST /rca/nuke-alerts
Requires the Settings & Admin page, `tab.admin.danger`, and `aiops.data.clear`. Deletes all SolarWinds alert records. Administration -> Danger zone shows it to holders of `aiops.data.clear`.

### POST /rca/resolve-alert?alert_id=&node_name=
Requires the Active Board tab and `aiops.alerts.acknowledge`; verifies access to the alert's site. `alert_id` selects the record to resolve; optional `node_name` is included in the operator timeline message.

### POST /rca/resolve-site
Requires the Active Board tab and `aiops.alerts.acknowledge`. Body: `{site_name}`; verifies site scope, resolves every unresolved alert at the site, records the operator action when alerts were resolved, clears stale Needs Dispatch state, clears the in-memory investigating marker, and broadcasts an AIOps update. Returns a zero count when the site exists but has no unresolved alerts.

## AIOps Endpoints (/aiops)

Every route requires the `AIOps RCA` page permission.

### GET /aiops/dashboard
Requires the Active Board tab. Returns alerts, timeline events, and grid payload filtered by the caller's allowed site types.

### GET /aiops/sitrep
Requires the Global Correlation tab, `reports.generate`, and access to all site types. Returns a generated global SITREP.

### GET /aiops/sites
Requires the Active Board tab. Returns monitored locations with maintenance status, filtered by the caller's allowed site types (administrators receive all).

### PATCH /aiops/sites/{site_id}/acknowledge
Requires the Active Board tab and `aiops.alerts.acknowledge`; acknowledges uncorrelated, unresolved alerts for the site after site-scope validation. Send the session using the normal bearer header; the middleware retains legacy query-token compatibility.

## Logbook Endpoints (/logbook)

### GET /logbook/roles

Returns available role names for shift-logbook filters.

### GET /logbook/entries?role_filter=All&start_date=&end_date=

### POST /logbook/entries?role=analyst&shift_period=Morning&content=&custom_date=
Requires Active Shift tab and `logbook.entries.submit`. Accepted `shift_period` values are Morning, Afternoon, Evening, or No Shift; content must be non-empty and at most 20,000 characters. The server derives author identity from the session and forces non-admin role to the caller's role.

### PATCH /logbook/entries/{entry_id}
Body: `{"is_deleted": true|false}`. Soft delete/restore; only the author, an administrator, or a caller with `logbook.entries.manage` may change another user's entry.

### POST /logbook/generate-summary
Requires the Active Shift tab and `reports.generate`. Body: `{role_filter, shift_period, timeframe_label, auto_append, timeframe}`. Supported timeframes are `shift`, `fullday`, and `week`. End-of-day and end-of-week summaries include all shift periods and omit earlier generated rollups.

The service reads at most 200 non-deleted entries and allows up to five minutes for a complete, multi-batch LLM summary. If the provider fails, returns partial batches, or times out, the service returns a deterministic summary based on the source entries. The response sets `used_fallback` and includes a message.

## Reporting Endpoints (/reporting)

### GET /reporting/executive-intel
Requires `tab.reporting.daily-fusion`.

### GET /reporting/saved-reports
Requires `tab.reporting.library`.

### GET /reporting/daily-briefings
Requires `tab.reporting.daily-fusion`.

### POST /reporting/generate-daily
Requires Daily Fusion tab and `reports.generate`. Generates the previous-local-day fusion report via LLM and returns it; the worker's scheduled job also archives that day's report.

### POST /reporting/broadcast
Requires Daily Fusion tab and `reports.dispatch`. Body: `{report_date, content, recipients}`; recipient addresses are validated, comma/semicolon separated, and limited to 20.

### POST /reporting/broadcast-custom

Body: `{title, content, recipients}`. Requires the Report Builder tab and `reports.dispatch`; recipients are validated and limited to 20 addresses.

### POST /reporting/save-report
Requires Report Builder tab and `reports.library.manage`. Body: `{title, author, content}`.

### DELETE /reporting/saved-reports/{report_id}
Requires Shared Library tab and `reports.library.manage`.

### POST /reporting/generate-custom
Requires Report Builder tab and `reports.generate`. Body: `{target, days_back, objective, analyst}`.

Optional `article_ids` may be provided to use selected articles instead of a text search. A successful start returns a `generation_id`.

### GET /reporting/generate-custom-status?generation_id=

Requires Report Builder tab. Returns custom-report progress or the completed result for the supplied generation ID. The completed/error result is removed after it is read once; state is in API-process memory.

### POST /reporting/search-articles

Requires Report Builder tab. Body: `{target, days_back}`. Searches up to 30 articles in title, summary, or full content; parsed terms are ORed. `days_back` must be from 1 through 30.

## Settings Endpoints (/settings)

### GET /settings/config
Returns LLM and email-sender configuration. Requires the Settings page and AI & SMTP tab. It includes the SMTP relay's non-secret fields and a `smtp_password_configured` flag; the SMTP password is never returned. `llm_enable_thinking` is the nullable shared vLLM reasoning mode. Nullable `llm_regional_weather_brief_enable_thinking`, `llm_global_brief_enable_thinking`, `llm_unified_brief_enable_thinking`, `llm_internal_brief_enable_thinking`, `llm_resource_brief_enable_thinking`, and `llm_infrastructure_stability_brief_enable_thinking` fields override that mode for their named briefs; null inherits the shared mode, and true/false enables/disables reasoning. Other providers ignore these reasoning options.

### GET /settings/users
Compatibility endpoint for the user directory; requires `tab.admin.users` and `identity.users.manage`. Unlike the newer `/user-admin/users` route it does not declare an additional router-level Settings page dependency.

### GET /settings/facilities and GET /settings/rss

`/settings/facilities` requires `tab.admin.facilities` or `resources.settings.manage` (Administration -> Resource Allocation picks the home base from it) and returns locations filtered by the current user's allowed site types (administrators receive all). `/settings/rss` returns keyword and feed data for the RSS settings view; it does not return the legacy user list.

RSS feed responses include `reliability_tier` (`unknown`, `low`, `medium`, `high`). `PATCH /admin/feeds/{feed_id}` accepts `{reliability_tier}` and requires `settings.rss.manage`. `/admin/feeds/import` accepts an optional `reliability_tier` CSV column; omitting it preserves an existing URL's tier, while a new URL defaults to `unknown`.

### GET /settings/email-contacts and GET /settings/network-orders

Both reads require the Settings & Admin page plus their corresponding tab grant. Email Contacts returns `{fiber:[{id,name,company,email,phone,sort_order}],onpage:[{id,department,email,sort_order}]}`. Network Orders returns `{records:[{id,a_location,z_location,circuit_network_order_id,company,associated_circuit_network_order_ids,sort_order}]}`.

Associated circuit IDs must reference one existing Network Orders & Circuits row. Settings replacements normalize links reciprocally; for Operational Email selection, each explicitly selected record includes only its immediate associations.

## Application Settings (`/application-settings`)

- `GET /application-settings` and `PUT /application-settings` — global application defaults and failed-login alert settings.
- `GET /application-settings/integrations` — requires `settings.application.manage`; returns effective notification destinations, crime alert contacts, and SAP status feed (`sap_status_feed_url`) settings plus environment/database source markers.
- `PUT /application-settings/integrations` — saves alert destinations, crime alert contacts, and the SAP status feed URL (HTTP(S), no credentials or fragment; a query string such as a tenant token is kept); writes require `settings.application.manage`. Explicit `null` resets a field to its environment value, while blank optional values disable that override.
- `GET /application-settings/fiber-network-database` — returns the SQL Server target, configured point/cable tables, and `passwordConfigured`; never returns the password.
- `PUT /application-settings/fiber-network-database/connection` — saves server name, IP, instance, optional TCP port/catalog, username, and optional write-only password; omission retains a saved password and `clearPassword` clears it.
- `POST /application-settings/fiber-network-database/test-connection` — tests the saved SQL login with `SELECT 1`; requires `settings.application.manage`.

All fiber SQL Server work (this test, column discovery, topology diagnostics, `/fiber-incidents/network-layer`, route tracing and preview) runs in the separate fiber gateway. When the gateway does not answer, metadata calls return status `GATEWAY_UNAVAILABLE` and fiber map/route calls report an `Unavailable` failure with a `fiber_gateway_*` code.
- `POST /application-settings/fiber-network-database/discover-columns` — accepts `{schemaName,tableName}` and reads only `INFORMATION_SCHEMA.COLUMNS` with parameters; it returns column metadata and no row data.
- `PUT /application-settings/fiber-network-database/tables` — saves the configured point/cable table mappings, including ICM role columns and optional selected columns.
- `GET /application-settings/risk-scoring` and `PUT /application-settings/risk-scoring` — writes require `risk.scoring.manage`.
- `GET /application-settings/scheduler` — registered jobs, defaults, bounds, and current schedules.
- `PATCH /application-settings/scheduler/jobs/{job_key}` — writes require `settings.scheduler.manage`; settings are bounded and reloaded by the worker without restart.

## System Branding (`/system/branding`)

- `GET /system/branding` is intentionally public so the sign-in page and application shell can render before authentication. It returns organization/application names, dark-/light-background logo data URLs, a favicon data URL, curated app/module icons, department/module labels, brand colors, and PDF classification/footer text; it contains no secrets. The favicon is used in the browser tab and as the clickable top-left home mark.
- `PUT /system/branding` requires the Settings & Admin page, Application Settings tab, and `settings.application.manage`. Its body uses the same fields as the GET response.
  - `logo_data_url` remains an alias for `logo_light_background_data_url`. If a request uses only the older field, the API fills both background variants.
  - Organization and application names can be up to 120 and 60 characters. Department and module labels can be up to 80 characters. The PDF classification and footer can be up to 64 and 500 characters.
  - Colors must use six-digit hex values. Dictionary keys and Lucide icon IDs must be in the catalog.
  - Each logo or favicon must use a PNG, JPEG, WebP, or SVG data URL. The decoded image limit is 512 KiB. The API checks raster signatures and accepts only static SVG content; scripts, event handlers, foreign content, and external references are not allowed.
  - Invalid input returns 422.
- Branding is stored in `system_config.branding_settings_json`. Colors affect brand surfaces and printable reports only; they do not alter appearance themes or risk/status colors.

## Admin Endpoints (/admin)

### POST /admin/fiber-network/topology-diagnostic

Requires `danger-zone.execute`. The request has no body. It checks the saved Fiber Network Database connection and point/cable table mappings by calling the Fiber Gateway; the diagnostic is read-only and does not change the source database.

The response contains `status`, `cable_rows_checked`, matched and unmatched start/end counts, `ambiguous_endpoints`, `truncated`, up to 50 `examples`, `provider_error_number`, and a safe `message`. Status values are `AVAILABLE`, `CREDENTIALS_NOT_CONFIGURED`, `INVALID_CONFIGURATION`, `AUTHENTICATION_FAILED`, and `UNAVAILABLE`. The check is bounded to 500 cable rows. Invalid request configuration that reaches the controller as an argument error returns `422`.

### GET /admin/lists
Returns keywords, feeds, users.

### POST /admin/keywords/bulk?raw_text=
Bulk add keywords (one per line: "word, weight").

### POST /admin/feeds/bulk?raw_text=
Bulk add feeds (one per line: "url, name").

### POST /admin/keywords/import
Requires `settings.rss.manage`. Body: `{csv_text}` with columns `word` (required; `keyword` also accepted) and optional `weight`. Adds new words and updates the weight of existing ones (matched after lower-casing); nothing is deleted. A blank weight is 10; anything else must be a whole number from 1 to 100. Duplicate words, unknown columns, and bad rows return 422 naming the row, and nothing is saved. At most 5,000 rows. Returns `{imported_rows, added, updated}`.

### POST /admin/feeds/import
Requires `settings.rss.manage`. Body: `{csv_text}` with columns `url` (required, HTTP(S), no credentials), optional `name` (blank is `New Feed`), and optional `reliability_tier` (`unknown`, `low`, `medium`, `high`). Adds new URLs and updates existing names/explicit tiers; an omitted tier preserves the tier for an existing URL and defaults a new feed to `unknown`. Nothing is deleted. Errors and limits as for keywords. Returns `{imported_rows, added, updated}`.

### PATCH /admin/keywords/{keyword_id}
Body: `{weight: N}`. Validates 1–100. The updated keyword weight affects new contextual article assessments; stored scores are unchanged until an explicit rescore.

### DELETE /admin/keywords/{keyword_id}

### DELETE /admin/feeds/{feed_id}

### POST /admin/config
Compatibility endpoint (requires `settings.ai-smtp.manage`) for allowlisted editable `SystemConfig` fields. It saves the SMTP relay that sends all mail. The SMTP password is write-only; omit it to retain the saved value. `llm_enable_thinking` accepts true/false/null for the shared vLLM reasoning mode. The nullable per-brief fields `llm_regional_weather_brief_enable_thinking`, `llm_global_brief_enable_thinking`, `llm_unified_brief_enable_thinking`, `llm_internal_brief_enable_thinking`, `llm_resource_brief_enable_thinking`, and `llm_infrastructure_stability_brief_enable_thinking` accept true/false to override or null to inherit. The retired Gmail and `active_smtp_provider` fields are rejected as unsupported. It cannot write system-maintained brief/risk-state fields; the current UI uses category-specific `/application-settings/*` routes for risk scoring, application defaults, and scheduler changes.

### POST /admin/config/test-email
Body: `{"recipient":"operator@example.com"}`. Sends a short test through the saved active sender profile; requires `settings.ai-smtp.manage` and returns HTTP 502 when delivery fails.

### GET /admin/assets/software
Requires the Settings & Admin page and `tab.admin.assets`. Returns `[{name}]`, sorted by name.

### GET /admin/assets/hardware
Requires the Settings & Admin page and `tab.admin.assets`. Returns every hardware asset as an object of the importable columns (`ip_address` … `last_updated`), sorted by IP address.

### POST /admin/assets/software
Requires `settings.assets.manage`. Body: `{csv_body: "..."}`. Replaces all software assets. A file without a `name` column or rows returns 422 `{detail}` and changes nothing.

### POST /admin/assets/hardware
Requires `settings.assets.manage`. Body: `{csv_body: "..."}`. Replaces all hardware assets. A file without an `IP Address` column, without rows, or with a bad number or date returns 422 `{detail}` naming the row and changes nothing.

### GET /admin/roles

### POST /admin/roles
Body: `{name, permissions, site_types}` (permission IDs; same rules as `/user-admin/roles`)

### PUT /admin/roles/{name}
Body: `{name, permissions, site_types}`

### POST /admin/users
Compatibility path (requires `admin.legacy-api`) for creating a display account without email. New UI uses `/user-admin/display-accounts`.

### POST /admin/registration-invites
Body: `{username, email, role, ttl_hours}`. Email is required; the invitation is delivered to that address.

### PUT /admin/users/{username}/role
Body: `{role}`. Replaces the user's roles with this single role (legacy compatibility; the UI uses `PUT /user-admin/users/{username}/roles`).

### POST /admin/users/{username}/reset-password
Body: `{new_password}`

### GET /admin/location

Returns the administrator's site registry. Contact records are managed separately and are not included in this general location payload.

### GET /admin/location/{location_id}/contacts

Returns `{"contacts":[...]}` for the requested site; a missing site returns `404`. The route requires `settings.facilities.manage`.

### PUT /admin/location/{location_id}/contacts

Replacement request (requires `settings.facilities.manage`): `{"contacts":[{"name":"Duty Manager","phone":"+1 (501) 555-0100 ext 4","email":"duty@example.com"}]}`. Contact entries support up to 50 rows, with each name, phone, and email optional. Values are trimmed; fully blank entries are omitted. A blank or `null` phone/email is allowed, while nonblank emails must be one valid address (max 254 characters) and nonblank phones must use a supported international-style number format, 7–15 digits, and an optional extension. Names are limited to 128 characters and phone values to 64. Invalid fields return `422`; an empty contacts list clears the site's contacts. Contact emails remain reference text and are never selected as mail recipients.

### PUT /admin/email-contacts/fiber and PUT /admin/email-contacts/onpage

Replacement endpoints (require `settings.email-contacts.manage`) for the Email Contacts tab. Fiber body: `{contacts:[{name,company,email,phone?}]}`. ONPAGE body: `{contacts:[{department,email}]}`. Each list accepts up to 250 rows, trims text, validates one email address per row and validates optional Fiber phone numbers. A rejected row returns `422` with `detail` starting `Row N:` (1-based), which the editor uses to mark that row and field. Empty lists clear that section. Successful changes create audit entries with the saved count, not contact details.

### POST /admin/email-contacts/fiber/import and POST /admin/email-contacts/onpage/import

CSV imports (require `settings.email-contacts.manage`) with JSON body `{csv_text,mode?}` (`mode` defaults to `merge`; `replace` replaces all rows in that directory). Fiber headers are `name,company,email` with optional `phone`; ONPAGE headers are `department,email`. Header names are case-insensitive. Merge updates Fiber contacts by email and ONPAGE contacts by department, preserving existing order and appending new entries. If a Fiber CSV omits the phone column, matching contacts keep their current phone; a blank phone cell clears it. CSV parsing reports row-level validation errors.

### PUT /admin/network-orders

Replacement endpoint (requires `settings.network-orders.manage`) for Network Orders & Circuits. Body: `{records:[{a_location,z_location,circuit_network_order_id,company,associated_circuit_network_order_ids?}]}`; up to 250 complete rows are accepted. Associations reference other table rows by circuit/network-order ID, are reciprocal, and must point to an existing, unambiguous ID. Text is trimmed and bounded, and an empty list clears the directory.

### POST /admin/network-orders/import

CSV import (requires `settings.network-orders.manage`) with JSON body `{csv_text,mode?}` (`merge` by Circuit/Network Order ID by default, or `replace` all rows). Required headers are `a_location,z_location,circuit_network_order_id,company`; optional `Associated Circuit/Network Order IDs` contains semicolon-separated IDs. Merge preserves existing associations when the optional column is omitted. Display headers such as `A location`, `Z location`, and `Circuit/Network Order ID` are accepted. Imports are limited to 1 MB and 250 data rows.

### POST /admin/location/import?mode=add|upsert|replace
Body: array of location dicts (the Facilities & sites page also builds this array from a CSV with columns `name, loc_type, district, priority, lat, lon`). Sites are matched by exact name. `add` inserts new names only; `upsert` also updates matching sites. `replace` upserts the file and then deletes only the sites whose names are missing from it: surviving sites keep their IDs, contacts, maintenance state, and Resource Management links, and contacts of removed sites are deleted. Equipment and techs at a removed site return to the Resource Management home base (deployed equipment goes into `MAINTENANCE`), and a removed home-base site resets the home base to LR Campus; each move is audited. Rows without a name or coordinates are skipped (and therefore count as missing in `replace`). Returns `{status, mode, count}`.

### PUT /admin/location?remove={id}&remove={id}
Body: array of location records. Rows with an `id` are updated; rows without one are inserted and need `name`, `lat`, and `lon` (missing type, district, and priority default to `General`, `Central`, `P3-Moderate`; a name that already exists returns `400`). Each `remove` id is deleted the way a `replace` import deletes a missing site: its contacts and Resource Allocation status go, and equipment and techs there return to the home base (audited). Inserts, updates, and removals run in one transaction.

Both location writes validate every row before saving anything: `lat` must be within -90..90, `lon` within -180..180, and a non-empty `priority` must start with `P1`–`P5` (labels such as `P3-Moderate` are kept as typed). The first failing row returns `400` with `detail` naming the row, for example `Row 2 (Site B): latitude must be between -90 and 90.` The Facilities editor applies the same rules, marks the bad cells, and does not submit.

### GET /admin/backups/status
Returns whether encrypted backups are configured, the byte limit, and the scheduled-retention policy. Key material is never returned.

### GET /admin/backups
Returns encrypted full-backup filename, kind (`Manual`, `Pre-restore safety`, or `Scheduled`), creation time, and size metadata. New pre-restore snapshots receive their own filename/category; older packages retain their original label until reclassified.

### POST /admin/backups
Creates and returns a manual encrypted full SQLite snapshot of every SQLite table. Legacy packages may contain a retired classifier artifact; it is validated but never restored. Stored database credentials are encrypted with the package; `.env` and environment variables are not included.

### GET /admin/backups/{backup_id}/download
Streams the selected encrypted `.nocbackup` package with `Cache-Control: no-store`.

### POST /admin/backups/{backup_id}/download-link
Creates a 60-second, path-scoped HttpOnly download cookie and returns a same-origin streaming URL. This lets the browser download large packages without buffering the entire backup in JavaScript or placing the session token in a URL.

### DELETE /admin/backups/{backup_id}
Deletes a manual or pre-restore safety backup. Scheduled backups are managed by the three-package retention policy and cannot be deleted through this endpoint.

### GET /admin/backups/staged
Lists encrypted staged packages with preparation state (`queued`, `preparing`, `ready`, or `error`), current preparation message/percent, and error detail when one occurs.

### POST /admin/backups/staged
Multipart upload with form field `file`, streamed without request buffering. Optional `X-Backup-Upload-Id` correlates browser diagnostics with server logs. Returns HTTP 202 after the encrypted package is saved and queued. The dedicated `restore-preparer` migrator container authenticates/decrypts it, validates the manifest/checksums/archive/SQLite integrity, applies schema migration, invalidates restored credentials in the staged copy, and persists the prepared database. The response and staged-list endpoint expose preparation progress. The database must be at Alembic head `20261125_0025` with either the canonical schema or the recognized legacy shape described in [Migration Compatibility](MIGRATION_COMPATIBILITY.md); older packages must be upgraded with the final Python-era release before migration to C#. Upload/preparation does not replace the active database.

### DELETE /admin/backups/staged/{stage_id}
Deletes a staged encrypted restore package.

### POST /admin/backups/staged/{stage_id}/restore
Starts a UI-managed restore for a prepared stage and returns HTTP 202 with a random `restore_id`. The service records durable status, announces a global restore notice, waits for backup/preparation file operations to finish, gates API requests, drains worker/webhook writes, closes WebSocket clients, creates a pre-restore safety backup, and atomically installs the prepared database. Restore phase messages and percentages are reported while the operation proceeds. On success the service removes only the restored staged package; other queued stages remain. A stage still preparing returns HTTP 409.

### GET /restore-status/active
This public endpoint reports the current restore notice. When idle, it returns `{ "active": false }`. During a restore, it returns only the state, message, and percent; it does not expose user or package details.

The SPA uses this endpoint to show the notice to every connected user, including non-administrators. It checks once on page load, on window focus at most every 30 seconds, and after an API call returns `503` with `code: "restore_in_progress"`. It polls every 1.5 seconds while a restore is active and does not poll while idle.

### POST /restore-status
Body: `{"restore_id":"<value returned by the restore request>"}`. Returns restore state and progress for up to 24 hours. The random ID is a status capability so progress remains available after the restored database revokes the caller's prior session. It exposes status only, not database contents or package paths.

The `database_backup` scheduler job creates a full encrypted snapshot every Sunday at 00:00 `America/Chicago` and keeps the latest three scheduled snapshots. Every `/admin/backup*`, `/admin/restore`, `/admin/export-all`, `/admin/import-all`, and `/admin/upload-db` route requires the Settings & Admin page, `tab.admin.backup`, and `backup.manage`. See [Maintenance](../operations/MAINTENANCE.md#restore-and-disaster-recovery) for the UI workflow and offline fallback.

### GET /admin/backup
Returns the legacy configuration backup containing keywords, feeds, monitored locations, and node aliases. This is a four-collection logical backup, not a full database snapshot.

### POST /admin/restore
Body: legacy backup data dict. Adds records that are not already present for those four collections.

### GET /admin/export-all
Exports the supported application-model subset, including site contacts. It excludes session, failed-login, invitation, recovery-request/token, account-audit, and scheduler-job configuration tables, so it is not a complete database backup. The export requires `backup.manage` and may contain password hashes, site contact details, and stored integration credentials; protect it as sensitive data.

### POST /admin/import-all
Body: JSON export data for supported models; set `"_merge": true` in the body to skip duplicate IDs. With the default `"_merge": false`, non-empty supported tables are cleared before inserting their supplied rows.

### POST /admin/upload-db
Accepts a `.db` upload and imports table rows into the current database. It does not replace the SQLite database file; make a file-level backup and stop other writers before using this administrative import.

### DELETE /admin/record?model_name=&record_id=
Generic record deletion.

### POST /admin/nuke
Body: `{tables: ["CloudOutage", "MonitoredLocation", "Article", "FeedSource", "Keyword"]}`. Other names are ignored by the service. This is a limited table-clear helper, not a full database reset. Clearing `MonitoredLocation` returns Resource Management equipment and techs at those sites to the home base and resets the home base to LR Campus, as for a replace import.

### POST /admin/nuke/crime
Deletes all crime data.

### POST /admin/nuke/weather
Wipes all weather/hazard/GeoJSON data.

### POST /admin/maintenance
Runs database maintenance (dedup, purge old data).

## LLM Endpoints (/llm)

Report-generation calls use a five-minute backend model-request budget; the production Nginx and Vite development proxies allow six minutes for `/llm/*` requests.

### POST /llm/test-connection
Body: `{llm_provider, llm_endpoint, llm_api_key?, llm_model_name, llm_enable_thinking?}`. Tests the selected OpenAI-compatible, Ollama OpenAI-compatible, Ollama native, or vLLM provider using its corresponding request and response format. For vLLM, an explicit thinking flag is sent as `chat_template_kwargs.enable_thinking`; omit/null leaves the provider default. The response includes discovered effective input/output/context limits. Published output limits are not capped by an application ceiling; a shared-context limit bounds the output available after the prompt and safety reserve. Missing metadata uses the 16,384-token fallback. The test requires `settings.ai-smtp.manage` and uses a 30-second timeout. A blank API key reuses the saved key only when the selected provider matches the saved provider.

### POST /llm/executive-weather-brief
Body: `{analytics, p1_at_risk, forecast_date?, forecast_data?}`. The Executive tab scopes current and selected-day metrics to its active facility filters and selected site types, then sends aggregate counts only. The executive request omits facility names, IDs, districts, and per-type breakdowns. Supply the exact `YYYY-MM-DD` forecast date and validated metrics together to add the selected-day outlook. The report uses plain-language headings, preserves material aggregate detail, separates current exposure from the selected-date forecast, and states important data limits without treating missing data as an all-clear. Its reader-centered writing guidance follows the principles in [ISO 24495-1:2023](https://www.iso.org/standard/78907.html). Current and selected-day evidence is enclosed in typed untrusted-data blocks. The Regional Grid per-brief reasoning override applies to this request. It uses the provider-reported output maximum (16,384-token fallback when unavailable), bounded by the actual prompt's remaining context. The shared adapter stitches continuations; nonempty output still truncated at the model/context limit returns with a warning that the report may be incomplete. Invalid or incomplete metrics return 422; remaining provider errors or empty output return 502.

### POST /llm/hazard-weather-brief

Requires the Regional Grid page, Hazard tab, and `reports.generate`. The body contains current `analytics`, up to 100 `affected_sites`, and `total_intersections`, plus an optional selected-day forecast tuple: `forecast_date`, `forecast_data`, `forecast_status`, a valid UTC `forecast_generated_at_utc`, up to 50 prioritized `forecast_sites`, and `total_forecast_sites`. Hazard analytics carries selected site types and up to 20 per-type breakdowns; totals and truncation flags remain explicit. Omitted/null forecast fields mean no forecast tuple; incomplete tuples return 422. The command validates all fields, encloses source values in typed untrusted evidence, and prioritizes P1 and critical infrastructure. It requests a complete four-section brief without a fixed word ceiling and uses the model's advertised maximum output (16,384-token fallback when unavailable), bounded by prompt/context safety. The provider adapter stitches output continuations; after truncation, a compact site/type prompt is retried using the same provider maximum within its larger remaining context. Remaining nonempty partial text is labeled; provider errors or empty output return 502. Limits: analytics 20,000 characters, up to 20 type details/three hazard labels each, 100 hazard records/50,000 characters, forecast metrics 50,000 characters, and 50 forecast site details/50,000 characters. Counts are bounded to 100,000 and cannot be lower than included detail. The current and forecast scopes share the selected types (or all authorized types). Forecast-only briefs are allowed; with neither current intersections nor forecast sites, the endpoint returns stable no-data without an LLM call.

## Operational Email Endpoints (/operational-email)

Every route requires `page.operational-email`, which covers templates, drafts, schedules, and delivery history (read). `POST /operational-email/send` additionally requires `email.operational.send`; `POST /operational-email/schedule` and `DELETE /operational-email/scheduled/{id}` require `email.operational.schedule`. Updating shared template defaults and managing signatures require `email.templates.manage`. All sends use the configured active global sender profile; callers cannot supply a From address.

### GET /operational-email/templates

Returns 13 catalog entries, message fields, and saved defaults. Each entry includes its `routing` value (`manual`, `to_only`, `onpage_directory`, `company_contacts`, `fiber_outage`, `fiber_follow_up`, or `maintenance_follow_up`) and `circuit_scoped_bcc` flag. The response also includes the sender address, active sender provider/readiness (`smtp_provider`, `smtp_enabled`), current Central abbreviation, latest Global Dashboard shift analysis and timestamp, and attachment limits.

The catalog contains 11 established workflow templates, a separate Fiber Maintenance Notification, and Fiber Incident Update for the incident-scoped sender. Fiber Maintenance is distinct from Maintenance Notification.

### GET /operational-email/reference-data

Returns Fiber contacts and Network Orders/Circuit IDs by default. Add `include_onpage=true` only for the After-Hours ONPAGE or Fiber Outage ONPAGE composer to include ONPAGE department contacts. This route requires the `Operational Email` page grant.

### PUT /operational-email/templates/{template_key}

Requires `email.templates.manage`. Updates `default_subject`, `default_body`, `default_to`, `default_cc`, and `default_bcc` for Operational Email templates.

Recipient defaults follow these rules:

- Fiber Outage without selected circuits defaults To to the active Global From address. With circuits, the message goes to each company's mapped Fiber contacts, with Global From in Cc. Grouped follow-ups use the successful source company's recipients; a single-message source keeps Global From in To.
- Fiber Maintenance sends to Fiber contacts matched to each company. Global From is always in Cc with the administrator default and per-message Cc.
- Fiber Outage ONPAGE always uses Global From in Cc and ONPAGE contacts in To. These defaults cannot be edited here.
- Maintenance Start, Maintenance Cancelled, and Maintenance Complete support administrator-configured Cc defaults. Linked messages combine those defaults with the source Cc, and the sender can edit them.

Template text accepts only that template's defined placeholders. Morning Report uses the live shift-analysis source as its body. Users with page access can edit a composed message without changing shared defaults.

### GET /operational-email/signatures

Lists active administrator-configured signatures so page users can choose an active signature, the administrator default, or no signature.

### GET /operational-email/signatures/manage

Requires `email.templates.manage`. Lists active and inactive signatures for signature management and reactivation.

### POST /operational-email/signatures

Requires `email.templates.manage`. Create operation: `{name, content, is_active?, is_default?}`. Signature content is plain text, at most 4,000 characters, and can be selected by Operational Email page users.

### PUT /operational-email/signatures/{signature_id} and DELETE /operational-email/signatures/{signature_id}

Requires `email.templates.manage`. Updates signature name/text/active/default state. DELETE deactivates the signature; it does not remove existing message records. Selecting a new default clears the prior default.

### POST /operational-email/send

Body: `{template_key, to, cc?, bcc?, subject?, body?, fields?, attachments?, maintenance_notice_id?, source_email_id?, signature_id?, use_default_signature?}`. The service saves a snapshot and delivery outcome. Fiber Maintenance and Fiber Outage with selected circuits return an aggregate status and a result for each company. A scheduled send creates one schedule per selected company.

**Recipients and circuit details**

- BCC is supported by every template except After-Hours ONPAGE and Fiber Maintenance. The searchable Fiber-contact BCC selector appears only on Fiber Outage and Fiber Outage Resolution.
- For Fiber Outage, ONPAGE, and linked outage messages, a BCC copy includes circuit/network-order details only when the recipient's Fiber-contact company matches the circuit's company. Other BCC recipients receive a separate copy with those fields blank. The rest of the message remains. This applies to immediate and scheduled delivery.
- Mapped contacts go to the company-specific To field. They are not automatically copied to BCC.
- Fiber Maintenance requires configured Network Order/Circuit records and at least one Fiber contact for each selected company. It creates one message per company. Each message puts only that company's mapped contacts in To, puts active Global From in Cc with the configured default Cc, and allows per-message Cc edits.
- Each Fiber Maintenance message includes only that company's selected circuits. Each circuit ID appears on the same line as its A/Z locations. Contact names and phone numbers are not inserted into message text.
- Scheduled Fiber Maintenance uses the same company-specific snapshots. Fiber Maintenance and selected-circuit Fiber Outage previews are read-only and rendered separately for each company from shared defaults.
- Fiber Outage requires a Location entered by the operator. Network Orders/Circuit IDs are optional. Without configured circuits, To defaults to Global From.
- Fiber Outage ONPAGE sends selected ONPAGE contacts to To and active Global From to Cc.
- BCC addresses are SMTP envelope recipients. They do not appear in visible message headers.
- Attachments are allowed only for Morning Report: at most five files, 5 MiB per file, and 20 MiB total.

**Linked follow-ups**

- Maintenance Start, Maintenance Cancelled, and Maintenance Complete require a successfully sent Maintenance Notification or Fiber Maintenance Notification in `source_email_id`. Maintenance Complete also accepts the legacy `maintenance_notice_id`.
- Linked maintenance messages inherit source details and recipients. Senders can edit Cc; BCC is preserved. Maintenance Cancelled also requires a cancellation reason.
- Maintenance Start and Maintenance Cancelled include Network Orders/Circuit IDs and paired A/Z locations. Maintenance Complete includes those details in its fields and close-out message.
- A grouped Fiber Maintenance source appears once. Each linked maintenance message is sent to every company whose original message succeeded.
- Fiber follow-up and resolution templates require `source_email_id` to identify a successfully sent Fiber Outage message. Fiber Outage ONPAGE is a one-shot message and cannot be a source. Follow-ups already linked to an ONPAGE message remain in history.
- A grouped Fiber Outage source appears once. Each update or resolution is sent to every company whose original delivery succeeded. It retains that company's source recipients and circuit subset. Single-message source routing does not change.
- Circuit-filtered BCC-only copies use active Global From in To; BCC recipients remain hidden in the SMTP envelope. For a grouped send, recipients who receive no circuit details get one circuit-free copy per address and send occurrence. This also applies to linked follow-ups.
- Grouped Fiber Maintenance follow-up BCC copies use the same company-specific circuit filtering. They retain MOP and other non-circuit details.

**Message fields and rendering**

The HTML alternative bolds Network Orders/Circuit IDs from structured message fields. The plain-text alternative is preserved.

Operational Email date/time fields use calendar controls. Maintenance notifications include:

- a ticket title and date/time pickers;
- Risk: `None`, `Low`, `Medium`, or `High`;
- Disruption: `Non-Disruptive`, `Potentially Disruptive`, or `Disruptive`;
- a required Department performing the change selector: `IT Network` or `The Network Operations Center`;
- one optional Expected impact field for operational and departmental effects.

Planned maintenance windows use `MM/DD/YY HH:MM AM/PM` in the application time zone, followed by the current CST/CDT label. Other date/time fields use that format and show a time-zone suffix only when the template defines one. Application Timezone is set automatically and cannot be edited in the composer.

Fiber Maintenance and its linked Maintenance Start/Cancelled/Complete templates label their combined details field Network Orders/Circuit IDs and A/Z locations. Other Fiber templates use Network Orders/Circuit IDs. Fiber Maintenance includes MOP Type (`Demand`, `Standard`, or `Emergency`) and Expected impact. Fiber Outage no longer asks for Estimated restoration or Requested action; a follow-up may include an updated restoration estimate.

Fiber Outage updates and resolutions can be sent repeatedly and remain linked to the original ticket. Grouped sources appear once; linked messages go to each company with a successful original delivery. Linked outage BCC copies show circuit details only for matching contact companies and retain the rest of the message for other contacts. Other templates provide multi-select contact lookup and editable recipient fields. After-Hours ONPAGE provides ONPAGE contact lookup for To and has no Cc/Bcc fields.

Morning Report uses the latest `SystemConfig.rolling_summary` shift analysis from Global Dashboards. The service refreshes the source before delivery and sends the saved text without a date, window, title, or executive-summary wrapper.

Selecting a Network Order/Circuit includes that record's direct associations only. The system does not follow associations from auto-included circuits. Operators can remove an associated circuit or select another circuit to include its direct associations. Pasting configured IDs into the details field follows the same one-level rule.

Fiber Outage ONPAGE accepts optional free-text `rcount`, `maps_url`, and `closest_hand_hole` fields. The message body includes these values. Fiber Outage Follow-up and Resolution no longer ask for Current status or Current service status.

The service saves a snapshot of the selected signature name/content, recipients, message fields, and attachments when the user sends or schedules a message. A scheduled Morning Report refreshes only its shift-analysis source at delivery time.

### POST /operational-email/schedule

Same message body as `/send`, plus `schedule`:

- One-time: `{schedule_type: "once", scheduled_at: "<timezone-aware ISO 8601>"}`.
- Daily: `{schedule_type: "daily", recurrence_time: "HH:MM", timezone: "America/Chicago"}`.
- Weekly: `{schedule_type: "weekly", recurrence_time: "HH:MM", recurrence_weekday: 0..6, timezone: "America/Chicago"}`, where Monday is 0 and Sunday is 6.

The server stores a message/signature/attachment snapshot. The worker processes schedules every minute; recurrence uses Central wall-clock time and observes daylight-saving changes. A scheduled Morning Report refreshes only its source shift analysis at delivery time; its signature and other scheduled content remain snapshotted.

### GET /operational-email/scheduled

Lists pending, recurring, and currently processing email schedules.

### DELETE /operational-email/scheduled/{email_id}

Cancels a pending one-time or recurring send. A delivery attempt already in progress returns `409`.

### GET /operational-email/history?limit=100

Returns recent delivery attempts, outcomes, recipients, subject, sender, and attachment names. `limit` is bounded to 1–250.

### GET /operational-email/history/{delivery_id}

Returns the full stored message and recipient snapshot for one delivery attempt.

### GET /operational-email/maintenance-notices?limit=100

Lists successfully sent Maintenance and Fiber Maintenance notifications available to Maintenance Start, Maintenance Cancelled, and Maintenance Complete compositions; each grouped Fiber Maintenance delivery batch appears once.

### GET /operational-email/fiber-outages?limit=100

Lists successfully sent Fiber Outage records available as sources for linked progress updates and resolution notices; each grouped Fiber Outage batch appears once.

## Fiber Incident Console (`/fiber-incidents`)

Every route requires `page.fiber-incidents` (Fiber Incident Console). Mutations additionally require `fiber.incidents.create`, `fiber.incidents.manage`, `fiber.incidents.communications.send`, or `fiber.incidents.close` as listed below. These grants are not added to existing analyst/custom roles automatically. Incident communication routes do not require the broader Operational Email page grant.

- `GET /fiber-incidents/active-board` — compact active-only summaries, assigned/dispatched/deployed/incomplete crew totals with company/type breakdowns, unique active-span length/completeness, restoration metrics, network-source readiness, and span overlays. The React page polls it every 3 seconds; restored spans remain in totals/overlays until the incident closes. Released groups are excluded from deployed and incomplete totals.
- `GET /fiber-incidents/companies` — company/type configuration for the Companies & Crew Types tab; crew types contain names only. `POST /fiber-incidents/companies`, `PUT|DELETE /fiber-incidents/companies/{companyId}`, and `POST /fiber-incidents/companies/{companyId}/crew-types`, `PUT|DELETE /fiber-incidents/companies/{companyId}/crew-types/{crewTypeId}` require `fiber.incidents.manage`. Company/type names are trimmed, required, at most 128 characters, and unique case-insensitively (within each company for crew types). A company with crew types or a crew type used by an incident group cannot be deleted; configuration renames do not rewrite incident snapshots.
- `GET /fiber-incidents/network-layer?bbox=west,south,east,north` — viewport-scoped fiber-only `application/geo+json` with `X-Source-Revision` and `X-Source-Retrieved-At`. Bounds must be finite ordered WGS 84 values. Responses are capped at 10 seconds, 20 MiB, and 10,000 features; incomplete responses are rejected rather than rendered partially. Cable features carry `inService` (a mapped existing status and not flagged disabled).
- `GET /fiber-incidents/route-preview?start=&end=` — traces two station IDs/GlobalIDs exactly as incident creation does, without writing. Returns `{status, message, spanCount, totalMeasuredLengthM, spans:[{name, geometry, measuredLengthM}], startGeometry, endGeometry}`: `READY` with the route, `INVALID` with the same reason creation would return, or `UNVERIFIED` when the source cannot confirm. A missing endpoint returns 422. Requires only page access.
- `GET /fiber-incidents/reference-data/network-orders` returns reference row IDs and circuit/A/Z/company labels. `GET /fiber-incidents/reference-data/email-contacts?circuitIds=...` requires `fiber.incidents.communications.send` and returns Fiber contacts only for selected circuit companies.
- `POST /fiber-incidents/{incidentId}/circuits` requires `fiber.incidents.manage` and accepts `{circuitIds}` with 1–250 unique positive row IDs from the Network Orders/Circuits reference directory. The server appends the selected values as incident snapshots, preserves their selection order, records a timeline and audit event, and returns refreshed detail. Invalid or unknown row IDs return 422, an already-linked circuit returns 409, and a closed incident returns 404.
- `POST /fiber-incidents` requires `fiber.incidents.create`. `startedAt` must include an ISO-8601 offset; start/end splice IDs and A/Z locations are saved as the original incident endpoints. Selected circuits and optional `initialCrewGroups` (`crewTypeId`, `crewCount`, `leadNames`, `leadName`, `phone`, `email`) are snapshotted. Group counts are 1–500; each group needs 1–20 unique roster lead names, an optional primary lead name, and a valid phone number or single email address. Invalid contact fields return 422 with field names such as `initialCrewGroups[0].phone`; the client shows the message beside the field. Each incident may have one group per crew type. A confirmed invalid/disconnected/ambiguous source route returns 422 without a write; an unverified/unavailable trace still creates a `PENDING` incident.
- `GET /fiber-incidents/{incidentId}` returns incident snapshots, routes, affected sections, counted `crewGroups` (company/type labels, counts, roster `leadNames`, primary `leadName`/`phone`/`email`, and milestones), timeline, factual closure brief/reason, and KMZ status when present. Newly added source-confirmed damage is included in `sections`; the open detail immediately applies the mutation response and refetches this exact detail query. The Affected spans list is collapsible and paginates 25 rows at a time. `GET /fiber-incidents/history?beforeId=&limit=100` pages closed incidents newest-first (`limit` 1–250); each history row can open the saved AI brief.
- `GET /fiber-incidents/{incidentId}/brief` returns the incident's latest AI brief as `{content, generated_at}` (both null before the first successful generation; 404 for an unknown incident). `POST /{incidentId}/brief/generate` additionally requires `reports.generate` and starts a background generation returning `{status, generation_id}`; poll `GET /fiber-incidents/brief/status?generation_id=` for `{stage, message, percent, error}` (`{status: "unknown"}` once finished or unknown). Generation fails with "AI is currently disabled in settings." while AI is inactive, and a failed run keeps the previous brief.
- `POST /fiber-incidents/{incidentId}/crew-groups` requires `fiber.incidents.manage` and accepts `{crewTypeId, crewCount, leadNames, leadName, phone, email}`.
- `PUT /{incidentId}/crew-groups/{crewGroupId}` updates the count, roster names, and primary lead contact. `leadName` may be blank, but each group must have a valid phone or one email address. Invalid or missing values return field-specific 422 details.
- `POST /{incidentId}/crew-groups/{crewGroupId}/milestones` accepts only `{milestone}` with `DISPATCHED`, `ON_SITE`, `WORK_STARTED`, `WORK_COMPLETED`, or `RELEASED`. The server assigns UTC time; clients cannot backdate or provide timestamps. Milestones must be nondecreasing. `RELEASED` is terminal, does not require `WORK_COMPLETED`, stops deployed and incomplete counting, and causes later edits or milestones to return 409.
- `POST /{incidentId}/routes`, `POST /{incidentId}/sections/restore-range`, and `POST /{incidentId}/timeline` also require `fiber.incidents.manage`. Additional routes must come from mapped source topology and connect to the incident. The route response includes refreshed incident detail with the newly added affected sections.
- Range restoration validates route order and updates every span between the two points in one atomic operation. A route point with sequence N starts span N. The operation updates spans whose sequence is at least the start point's sequence and lower than the end point's sequence.
- `GET /{incidentId}/communications`, `POST /{incidentId}/communications`, `PUT /{incidentId}/communications/{communicationId}`, and `POST /{incidentId}/communications/{communicationId}/send` require `fiber.incidents.communications.send`. Drafts and exact company-recipient snapshots are saved before send. Each company receives only its own circuit details, and each delivery links to the existing Operational Email message/delivery history. Retries append delivery-attempt history and retry only failed groups.
- `POST /{incidentId}/close` requires `fiber.incidents.close`; unresolved sections require `{confirmUnrestored: true, closureReason: "..."}`. Closure saves the factual brief and KMZ state, then starts an AI brief in the background without waiting for the LLM or requiring `reports.generate`; its response includes `briefGenerationId` for progress polling. The saved AI brief remains available from History, and AI failure never rolls back closure. `GET /{incidentId}/artifacts/kmz` downloads a ready archive with `Cache-Control: no-store`; unavailable/failed artifacts return 409. `POST /{incidentId}/artifacts/kmz/retry` requires the close permission and applies only to closed incidents with unavailable/failed artifacts.

The SQL Server source is separate from the application's SQLite database. The connection test sends only `SELECT 1`. Column discovery reads `INFORMATION_SCHEMA.COLUMNS` with a parameterized `SELECT`. The connector has no write operation and requests `ApplicationIntent=ReadOnly`; the configured SQL login must also be read-only.

The runtime ICM network provider fails closed until its table geometry and topology mappings are verified. Until then, viewport requests return 503 and incident creation records a pending route.

Legacy GIS settings columns remain in SQLite for compatibility, but the Application Settings HTTP routes that used them are retired. See [`specs/002-fiber-incident-console/contracts/fiber-incidents.md`](../../specs/002-fiber-incident-console/contracts/fiber-incidents.md).

## Resource Allocation Endpoints (/resources)

Resource Allocation manages equipment, field technicians, fiber sites, and the home base. Equipment includes mobile generators, static generators, and replacement equipment.

A technician can have the logical location `REMOTE`. This is not a monitored site or map marker. Location and status are separate, so a Remote technician can remain `AVAILABLE` and still counts in roster/readiness results.

Access requirements:

- Reading sites, equipment, or technicians requires `page.resources` and the Allocation Board, Equipment, or Personnel tab. The three tabs share these records. The `resources.settings.manage` permission alone also allows reads in Administration → Resource Allocation.
- Reading the readiness brief requires `page.resources` and `tab.resources.brief`.
- Creating, updating, deleting, or importing records requires `page.resources` and `resources.manage`.
- Assignment and site-status routes require `page.resources` and either `resources.allocate` or `resources.manage`.
- Setting the home base or adding, renaming, or deleting equipment categories requires `resources.settings.manage`.

Every write records `updated_at` and `updated_by`, plus before/after values in `account_audit_events`. Event types include `resource_equipment_created|updated|deleted|returned`, `resource_personnel_created|updated|deleted|returned|off_duty_expired`, and `resource_home_base_updated`. Automatic `OFF_DUTY` expiry is a system audit event with no acting user.

Errors: 404 means an ID is unknown. 422 means the body is invalid or a `site_id`/`tech_id` is unknown. Request bodies reject unknown fields. Enum values are case-insensitive in requests and uppercase in responses. Timestamps use UTC ISO-8601, except `off_duty_until`, which is an America/Chicago wall time without a time-zone suffix.

The `CAMPUS` location kind means the **home base**: the monitored site selected in Administration -> Resource Allocation, or LR Campus when none is set. Responses resolve it to the current home base name. Personnel `REMOTE` is separate from `CAMPUS` and `SITE`; it has no monitored-site ID.

### GET /resources/home-base and PUT /resources/home-base
GET (any Resource Allocation tab, or `resources.settings.manage`) returns `{site_id, name}` (`site_id` null and `name` `LR Campus` when unset). PUT (`resources.settings.manage`) takes `{site_id}`, a monitored site ID or `null` to reset to LR Campus, and returns the same shape. If the home-base site is later removed by a site import or Danger Zone clear, the setting resets to LR Campus.

### GET /resources/sites
Returns monitored sites whose `loc_type` contains `fiber` (case-insensitive), ordered by name and limited to the caller's allowed site types. Administrators see all site types. The endpoint supplies the allocation map and site pickers.

Each row contains `{id, name, lat, lon, loc_type, status, manual_status, equipment_status, status_note, status_updated_at, status_updated_by}`. `status` is `DOWN`, `GOOD`, or `DEGRADED`. The API derives it on every read using the most severe of `manual_status`, the operator's status (or `GOOD` if none is set), and `equipment_status`.

Equipment makes a site `DEGRADED` when equipment at the site or carried there by a tech is in a degrading status. This means `FAILED` equipment or a permanent install in `DEPLOYED`, `MAINTENANCE`, or `FAILED` status; see `GET /resources/rules`. Equipment does not make a site `DOWN` and does not clear an operator's status.

`status_note`, `status_updated_at`, and `status_updated_by` describe the operator's last change. They are all `null` when no operator change exists. Resource Allocation does not read AIOps alerts, priorities, or maintenance. AIOps does not read Resource Allocation status.

### PUT /resources/sites/{id}/status
`resources.allocate` or `resources.manage`. Body `{status, note?}`: `status` is `DOWN`, `GOOD`, or `DEGRADED` (any case); `note` is an optional comment (trimmed, at most 500 characters; blank clears it), for example why a site with ready equipment is degraded. Sets the operator's status and comment; `GOOD` clears the operator's status, and the site still shows `DEGRADED` while its equipment degrades it. Returns the site row above. 404 when the site is not a fiber site the caller can see; 422 for any other status or a longer comment. Each change is audited (`resource_site_status_updated`, with the comment).

### GET /resources/rules
Same grants as `GET /resources/sites`. The Resource Allocation rules, which the UI uses instead of its own copy: `{site_statuses, status_locations, install_statuses, movable_scores, install_scores, personnel_scores, site_scores, degrading_movable_statuses, degrading_install_statuses, max_site_note_length}`. `status_locations` maps each equipment status to the location kinds allowed for movable equipment; `install_statuses` are the statuses a permanent install (always at its site) may have. A status missing from `movable_scores` (`UNAVAILABLE`) is not counted in readiness.

### GET /resources/readiness
`page.resources` and the Allocation Board tab. The board's readiness, computed only on the server ([`ResourceReadiness`](../src/NocIfc.Application/Features/Resources/ResourceReadiness.md)) over all equipment and techs and the sites the caller may see: `{deployable, site, equipment, personnel, sites, installed}`, each `{points, total, percent}` (`percent` null when nothing is counted). `deployable` pools `equipment` and `personnel`; `site` pools `sites` and `installed`.

### GET /resources/equipment-categories
Allocation Board or Equipment tab, or `resources.settings.manage`. Equipment types in list order: `[{key, label, sort_order, item_count}]`. Equipment stores the `key`; every picker, filter, breakdown, and the readiness brief show the `label`.

### POST /resources/equipment-categories, PUT /resources/equipment-categories/{key}, DELETE /resources/equipment-categories/{key}
`resources.settings.manage`. `POST` body `{label}` (required, at most 64 characters) adds a type at the end of the list and returns 201 with the type. Its key is derived from the label: upper case, other characters as `_`, at most 32 characters. `PUT` body `{label}` renames a type; the key stays, so items keep their type. `DELETE` removes a type no equipment uses. 422 for a duplicate key or label (any case), a label with no letter or digit, or deleting a type in use; 404 for an unknown key. Each change is audited.

### GET /resources/readiness-brief
Readiness Brief tab. Returns `{content, generated_at}`: the latest readiness brief as Markdown and when it was generated, both `null` before the first one.

### POST /resources/readiness-brief/generate and GET /resources/readiness-brief/status
Both need the Readiness Brief tab; `POST` also needs `reports.generate`. It starts an LLM readiness brief in the background ([`ReadinessBriefCommands`](../src/NocIfc.Application/Features/Resources/ReadinessBriefCommands.md)) and returns `{status: "started", generation_id}`. `GET .../status?generation_id=` returns the progress record `{stage, message, total_items, processed_items, percent, error}` (stages `gathering`, `synthesizing`, then `complete` or `error`), or `{status: "unknown"}`. The brief covers all equipment, all techs, and every fiber site. Generation fails when AI is disabled, when there is nothing to report, or when the model returns an error or nothing; a failure keeps the previous brief. A database restore in progress also refuses to start one.

### PUT /resources/equipment/{id}/assignment and PUT /resources/personnel/{id}/assignment
Allocation changes; `resources.allocate` or `resources.manage`. Equipment body: `{status, status_description, location_kind?, site_id?, tech_id?, offsite_custodian?}`; personnel body: `{status, site_kind?, site_id?, off_duty_until?}`. Name, category, email, and phone stay as recorded, and the same validation as the full update applies. `off_duty_until` is an optional future `YYYY-MM-DDTHH:mm[:ss]` Central wall time with no offset; it is only valid for `OFF_DUTY`. Omitting it while the tech remains OFF_DUTY preserves the existing end time. Equipment keeps `is_permanent` only while it stays at the same site; moving it elsewhere clears the flag. Returns the updated record.

### GET /resources/equipment
Returns every equipment item ordered by name: `{id, name, category, status, status_description, is_permanent, location, created_at, updated_at, updated_by}`. `location` is `{kind, label, site_kind, site_id, site_name, tech_id, tech_name, offsite_custodian}`:

| `kind` | Meaning | Filled fields |
|---|---|---|
| `CAMPUS` | At the home base | `site_kind: "CAMPUS"`, `site_id` (home-base site, or null for LR Campus), `site_name` (home base name) |
| `SITE` | At a monitored site | `site_id`, `site_name` |
| `TECH` | Held by a tech | `tech_id`, `tech_name`, and the tech's **current** `site_kind`/`site_id`/`site_name`, resolved at read time (including `REMOTE`, with a null ID and name `Remote`) |
| `OFFSITE` | Controlled by someone else (vendor, other owner) | `offsite_custodian` |

`label` is display text such as `LR Campus`, `Pine Bluff Sub`, `Pine Bluff Sub (permanently installed)`, `With Pat Tech (LR Campus)`, `With Pat Tech (Remote)`, or `Offsite: Acme Rental`. Equipment held by a Remote tech is not attributed to a fiber site.

### POST /resources/equipment and PUT /resources/equipment/{id}
`resources.manage`. Body: `{name, category, status, status_description, location_kind?, site_id?, tech_id?, offsite_custodian?, is_permanent?}`. `category` is an equipment-type key (any case); an unknown type is 422. `location_kind` defaults to `CAMPUS`. Only the field for the chosen kind is kept (`site_id` for `SITE`, `tech_id` for `TECH`, `offsite_custodian` for `OFFSITE`) and it is required. `is_permanent` marks equipment permanently installed at its site and requires `SITE`. `status` is `READY`, `DEPLOYED`, `MAINTENANCE`, `FAILED` (degraded past recovery), or `UNAVAILABLE` (in an outside custodian's ownership). `READY` and `FAILED` are allowed anywhere; `DEPLOYED` requires `SITE` or `TECH`; `MAINTENANCE` requires `CAMPUS` or `OFFSITE`, or a permanent install (serviced in place); `UNAVAILABLE` requires `OFFSITE` (served as `GET /resources/rules`). `name` ≤ 128, `status_description` ≤ 4,000, `offsite_custodian` ≤ 255 characters. `status_description` is required except for `READY`, where a blank value is stored as an empty string. POST returns **201** with the equipment item; PUT returns 200.

### DELETE /resources/equipment/{id}
`resources.manage`. Returns `{status: "ok"}`.

### GET /resources/personnel
Returns every tech ordered by name: `{id, name, email, phone, status, site_kind, site_id, site_name, created_at, updated_at, updated_by, off_duty_until}`. For `CAMPUS`, `site_name` is the home base name and `site_id` the home-base site (null for LR Campus). For `REMOTE`, `site_id` is null and `site_name` is `Remote`. Remote is a logical location rather than a monitored site and does not change availability or readiness scoring. `off_duty_until` is null for an indefinite or non-OFF_DUTY status; otherwise it is the scheduled America/Chicago wall time without an offset. The Worker returns due technicians to `AVAILABLE` within one minute and records `resource_personnel_off_duty_expired`.

### POST /resources/personnel and PUT /resources/personnel/{id}
`resources.manage`. Body: `{name, email?, phone?, status, site_kind?, site_id?, off_duty_until?}`.

- `status` is `AVAILABLE`, `EN_ROUTE`, `COMMITTED`, or `OFF_DUTY`.
- `off_duty_until` is optional and allowed only with `OFF_DUTY`. Supply a future `YYYY-MM-DDTHH:mm` America/Chicago wall time without `Z` or an offset. Use minute precision. Nonexistent spring-forward times are rejected. An ambiguous fall-back time uses its first (daylight-time) occurrence. Set it to `null` for indefinite `OFF_DUTY`.
- Changing status does not change location. Changing away from `OFF_DUTY` clears the end time.
- `site_kind` is `CAMPUS` (the home base, by default), `SITE`, or `REMOTE`. `site_id` is required only for `SITE` and is dropped for other kinds. `REMOTE` means the tech is not at the home base or a monitored site.
- `name` can be at most 128 characters.
- At least one of `email` and `phone` is required. `email` must be one address of at most 254 characters. `phone` allows digits, an optional leading `+`, common separators, 7–15 digits, an optional extension, and up to 64 characters. Blank values are stored as `null`.

Moving a tech also changes the reported location of all equipment they hold.

### POST /resources/equipment/import and POST /resources/personnel/import
`resources.manage`. Body: `{csv_text}`. The file can contain up to 1,000,000 characters and 1,000 data rows, plus a header row. The import adds or updates records; it does not delete them. The equipment and personnel headers may appear in any order. Header matching ignores case and converts punctuation to `_`. Unknown or duplicate columns are rejected.

Equipment columns: `id, name, category, status, status_description, location_kind, site, tech, offsite_custodian, is_permanent`. `name`, `category`, `status`, and `status_description` are required. A category must match an existing type key or the whole file is rejected.

Personnel columns: `id, name, email, phone, status, site_kind, site, off_duty_until`. `name` and `status` are required. Older files may omit `site_kind`.

Location and update rules:

- `site_kind` can be `CAMPUS`, `SITE`, or `REMOTE`. `REMOTE` requires a blank `site`; `SITE` requires a site name.
- If `site_kind` is omitted, a blank or `CAMPUS` site means `CAMPUS`, and a named site means `SITE`.
- `off_duty_until` is an optional America/Chicago wall time in ISO format, without an offset and at minute precision. If the column is present but empty, it clears the scheduled end. If the column is omitted, an existing end is preserved for an `OFF_DUTY` update.
- `site` and `tech` values are names; matching ignores case. `is_permanent` accepts `true`/`false`, `yes`/`no`, or `1`/`0`.
- A row with an `id` updates that record. Without an `id`, a unique name match updates the record; otherwise the import adds it. A record can appear only once in the file.
- The import removes a leading apostrophe before `=`, `+`, `-`, or `@` when the Admin export added it.

The server validates every row using the create/update rules and resolves its site and tech before writing. The first invalid row rejects the file with 422 and a message such as `CSV row N: …`. Returns `{imported_rows, added, updated}`. Administration → Facilities & sites → **Resource Allocation data** exports these columns, so re-importing an export updates the existing records.

### DELETE /resources/personnel/{id}
`resources.manage`. Equipment the tech holds returns to the home base first: deployed items go into `MAINTENANCE` with an explanatory status description, other statuses are kept, and each move is audited as `resource_equipment_returned`.

## Email Endpoints (/email)

### POST /email/regional-sitrep
Body: `{to, analytics, p1_at_risk, briefing, analyst_notes}`. Sends the Regional Grid Executive SitRep. `analytics` is the compile-map analytics object (at most 50,000 characters); the server builds the HTML body and the `weather-posture.svg` and `weather-breakdown.csv` attachments, HTML-encodes supplied labels, and renders `briefing` (≤ 20,000 characters) and `analyst_notes` (≤ 10,000) as safe Markdown. Up to 20 recipients. Requires the Regional Grid page and `email.send`. Returns `{status, message}`; validation failures return 422.

### POST /email/hazard-sitrep
Body: `{to, site_type_scope: string[], sites: [{site, site_type, district, priority, hazard, severity}]}` with at most 20 unique selected types and 50 current rows. An empty `site_type_scope` means all types in the current Hazard Analytics view. When the scope is nonempty, every row must belong to a selected type. The server sends a neutral situational-awareness report that identifies the site-type scope and includes site/type/district details; a mapped intersection is not represented as confirmed facility impact. Up to 20 recipients. Requires the Regional Grid page and `email.send`.

### POST /email/forecast-sitrep
Body: `{to, date, forecast_data, briefing, analyst_notes}`. Sends the selected day’s server-built email. When site-type breakdowns are present (up to 20), all totals and priority charts are restricted to those selected types; otherwise the report covers all authorized site types. The AI brief and analyst notes appear near the top, before charts for coverage, precipitation probability, forecast-text mentions, and available SPC categories/probabilities/significant areas. `forecast_data` is a validated JSON object up to 50,000 characters; `briefing` is limited to 20,000 characters and `analyst_notes` to 10,000. Only the provided day’s metrics are included; temperature ranges are not part of this report. Up to 20 recipients. Requires the Regional Grid page and `email.send`.

The former generic `POST /email/send`, which accepted caller-built HTML and attachment bytes, was removed.

### POST /email/broadcast-brief
Body: `{email}`. Sends the current unified brief via email; requires the Global Dashboards or Reporting page and `reports.dispatch`.

### POST /email/broadcast-global-brief
Body: `{email}`. Sends the current global threat brief via email (red header, US CI focus); requires either the Global Dashboards or Reporting & Briefings page and `reports.dispatch`.

### POST /email/broadcast-internal-brief
Body: `{email}`. Sends the last complete internal asset risk brief via email (purple header, asset risk focus); known batch-failure/skeleton output is rejected. Requires either the Global Dashboards or Reporting & Briefings page and `reports.dispatch`.

## WebSocket

Connect to `ws://localhost:8101/ws?token=<session-token>` on `main` (or `wss` through HTTPS). The user must have the `AIOps RCA` page and `tab.aiops-rca.board` grants. Dashboard pushes are filtered by allowed site types, and the connection is periodically revalidated so revoked sessions or grants are closed.

Receives JSON messages with type `dashboard_update` every 10 seconds containing alerts, timeline events, grid outages, per-site unresolved-alert counts, and alert count.

Send only authorized JSON object commands. `INVESTIGATING_UPDATE` and `RCA_UPDATE` both require `aiops.tickets.dispatch`; investigating-site commands are additionally checked against sender and recipient site scope. The server treats `RCA_UPDATE` as a resynchronization request, not a database action.


## `GET /api/v1/system/status`

Requires a signed-in session. Returns:

- `checked_at` and `maintenance`;
- `database`: `ok` or `unavailable`;
- `worker` and `webhook`: `{status, state, updated_at}` from process heartbeats. `status` is `ok`, `paused`, `stale`, or `unknown`; a heartbeat is stale after 30 seconds;
- `websocket_clients`;
- `backup`: `null`, or `{kind, started_at}` while a process writes a full backup. `kind` is `manual`, `scheduled`, or `pre-restore`;
- `ai_enabled` and `email_enabled`, which reflect the AI & integrations switches. These fields are `null` when the database is unavailable.

The frontend uses this response in the status bar and backup marquee. When AI or email is off, pages disable the related actions and show a tooltip. Users can still save Operational Email schedules.
