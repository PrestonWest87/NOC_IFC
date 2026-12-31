# Administration sections (`web/src/pages/admin/`)

One file per Administration section, built from the shared UI kit ([components/ui](../../components/ui/README.md)). Each section loads its own data with React Query when opened. Results of saves, imports, and actions are shown as toasts; state that belongs to a section (read-only notices, warnings, test results) is shown inline. Destructive or hard-to-undo actions confirm in a dialog (`ConfirmButton`); the most destructive require typing a word.

## `FacilitiesSection.tsx`

- `GET /settings/facilities` (retried twice, refetched on mount). Map of sites with coordinates on `ConusMap` (deck.gl scatterplot), full panel width at a responsive height; selecting a marker opens a details dialog.
- Viewers see a read-only directory (name, site type, district).
- With `settings.facilities.manage`, users can import CSV or JSON through `POST /admin/location/import?mode=add|upsert|replace`.
  - The browser reads CSV with `parseCsvRecords` into rows of `name, loc_type, district, priority, lat, lon`. `name` is required. Blank cells are omitted so the server can apply defaults. Unknown columns are rejected. CSV rows are posted like the JSON array.
  - **Template** downloads the headers. **Export CSV** downloads every site with those headers.
  - **Replace all** asks for confirmation because sites omitted from the file and their contacts are removed.
- The editable site table has columns for name, site type, district, priority, latitude, and longitude. `PUT /admin/location` saves changes.
  - The table has no pagination. Search covers name, type, district, priority, and ID. Filters cover site type, district, priority, and coordinates. Column headings sort through `aria-sort`; priority sorts by tier, with blanks last.
  - The table shows "Showing X of Y" and an unsaved-changes count, with Revert and Save controls. Save is enabled only when there are changes, and changed rows are marked.
  - The visible order changes only when filters or sorting change. An edited row does not move or disappear while it is being edited.
  - Clearing a coordinate sends an empty value, but the server keeps the saved coordinate for empty or zero values. The UI cannot clear a saved coordinate; see [`SqliteFacilityDirectoryStore`](../../../../src/NocIfc.Infrastructure/Persistence/Sqlite/SqliteFacilityDirectoryStore.md).
  - Unknown fields returned by the API are retained and sent back.
- **Manage** opens `SiteContactsDialog.tsx`: reference contacts shown in automatic ONPAGE email bodies (IFC never emails them). `GET`/`PUT /admin/location/{id}/contacts`. Name, phone, and email are optional; empty rows are dropped on save; at most 50 contacts. Client validation mirrors the API: one email address up to 254 characters; phone with an optional leading `+`, common separators, balanced digit-only parentheses, 7–15 digits, and an optional extension (`ext`, `x`, `#`); no control characters. Errors show on the field.

## `ResourceAllocationSection.tsx`

Administration → Resource Allocation, shown for `resources.settings.manage` (it has no `tab.admin.*` grant), matching its API. Moved out of Facilities & sites.

- **Resource home base** panel (`HomeBasePanel`): a site picker with "LR Campus (default)" that saves through `PUT /resources/home-base` and refreshes the Resource Allocation equipment/personnel queries, whose labels use the home base name.
- **Equipment types** (`EquipmentTypesPanel`): each type with its item count, an inline rename (`PUT /resources/equipment-categories/{key}`; the key stays), and delete, which asks for confirmation and is disabled while equipment uses the type. **Add type** posts a label to `POST /resources/equipment-categories`. Changes refresh the type list and equipment.
- **Resource Allocation data** (`ResourceCsvPanel`): For technicians and equipment, **Export CSV** fetches every record and downloads it with the import columns. `exportPersonnelCsv` and `exportEquipmentCsv` are in `pages/resources/resources.ts`.

  **Template** downloads the import columns. **Import CSV** appears only with `page.resources` and `resources.manage`. It uses [`CsvImportControl`](../../components/CsvImportControl.md) in merge-only mode and posts through `useCsvImport` to `/resources/{personnel|equipment}/import`. The panel refreshes Resource Allocation lists and shows a toast with the added/updated counts or the server's row error. See the [Resource Allocation import API](../../../../reference/API.md).

## `EmailContactsSection.tsx`

Two ordered tables: **Fiber** (name, company, email, optional phone) and **ONPAGE** (department, email), from `GET /settings/email-contacts`. Everyone with the tab can export CSV (import-compatible headers, display order). Users with `settings.email-contacts.manage` add, edit, remove, and save each list (`PUT /admin/email-contacts/fiber|onpage`) and import CSV (`POST .../import`, merge/update matches or replace all; ≤1 MB). Fiber CSV merges by email and keeps phones when the phone column is omitted; ONPAGE merges by department. Saving or importing one list leaves unsaved edits in the other. The server validates fields, caps each list at 250 rows, and audits counts only.

## `NetworkOrdersSection.tsx`

A/Z circuit references (A location, Z location, circuit/network order ID, company) with reciprocal associations chosen in a `SearchableMultiSelect` (only IDs that are unique in the table can be associated). Renaming or removing an ID updates every other row's associations. `GET /settings/network-orders`; users with `settings.network-orders.manage` save with `PUT /admin/network-orders` or import CSV (`POST /admin/network-orders/import`, merge by ID or replace; the optional associated-IDs column is semicolon-separated). Export CSV is available to everyone with the tab. Operational Email adds only the immediate associations of explicitly selected circuits. The server caps the list at 250 records.

## `AssetsSection.tsx`

These inventories supply the Internal Risk brief. Everyone with the tab can use **Export CSV**. It calls `GET /admin/assets/software|hardware` and downloads the import columns.

With `settings.assets.manage`, each panel also shows **Template** and **Import CSV**. Each import replaces that entire inventory:

- Software uses `POST /admin/assets/software` and requires a `name` column.
- Hardware uses `POST /admin/assets/hardware` and requires an `IP Address` or `ip_address` column.

The server validates each file. A 422 response includes the reason, which the page shows as an error.

## `RssSection.tsx`

The section reads keywords and RSS feeds from `GET /settings/rss`. It is read-only without `settings.rss.manage`.

With that permission, users can export, download templates, and import both lists as CSV:

- Keywords use `word,weight` and `POST /admin/keywords/import`. The import adds words and updates existing weights.
- Feeds use `url,name,reliability_tier` and `POST /admin/feeds/import`. The import adds URLs and updates names. If a feed's tier is omitted, its existing tier is kept.

Imports never delete records. Users can also bulk-add keywords (`word, weight` per line through `POST /admin/keywords/bulk`) and feeds (`URL, Name` per line through `POST /admin/feeds/bulk`), delete either kind of record, edit feed reliability tiers (`unknown`, `low`, `medium`, `high`) through `PATCH /admin/feeds/{id}`, and edit keyword weights inline.

Keyword weights range from 1–100. Enter saves; Escape cancels. The page uses `PATCH /admin/keywords/{id}`.

**Recent articles** does not require `settings.rss.manage`. It appears for users with the Threat Telemetry page and `tab.threat-telemetry.rss`. The list reads `GET /threat/articles?category=live` every minute. Pinning or boosting also needs `threat.articles.pin` or `threat.articles.boost`.

**Pin** calls `POST /dashboard/articles/toggle-pin`; **+15** calls `POST /dashboard/articles/boost-score`. Each control appears only with its permission. RSS triage also has an Unscored view and assessment details.

## `IntegrationsSection.tsx`

AI and SMTP configuration from `GET /settings/config` (refreshed every minute; the form is filled once so the refresh does not discard edits). Read-only without `settings.ai-smtp.manage`.

- **Language model:** provider (OpenAI-compatible, Ollama OpenAI-compatible, Ollama native, vLLM), base endpoint, model, API key (write-only; a blank key keeps the saved one; **Clear saved API key** confirms), context window, and **Enable AI**. For vLLM, **Reasoning / thinking mode** chooses the shared provider-default/enable/disable mode (`chat_template_kwargs.enable_thinking`). **Reasoning per large brief** stores Inherit/Enable/Disable for Regional Grid weather, Global, Unified, Internal Risk, Resource Readiness, and Infrastructure Stability; Inherit uses the shared mode. Large briefs request the provider-reported output maximum, bounded by remaining context; missing metadata falls back to 16,384 tokens. Other workflows may retain smaller task budgets. **Test connection** posts the current form to `POST /llm/test-connection` and shows the result inline.
- **SMTP relay:** server, port, username, password (blank keeps the saved one), sender, fallback recipient, **Enable SMTP**, and a test email to the saved settings (`POST /admin/config/test-email`).
- **Save configuration** posts `POST /admin/config`, omitting a blank API key or SMTP password.

## `AuthSection.tsx`

The **Auth** section reads `GET /settings/auth/microsoft` and is limited to `tab.admin.auth`; saving requires `settings.auth.manage`.

- Edit the enabled state, tenant GUID, application/client GUID, client secret, and exact registered callback URI. A blank secret keeps the currently selected secret; the secret is never returned in API responses. The server validates the tenant/client GUIDs and callback scheme/path.
- Database-managed settings override `MICROSOFT_ENTRA_*` environment values. **Use environment settings** removes that override. Either change requires an API restart; the UI shows the pending-restart state.
- The live SQLite database does not field-encrypt the saved client secret. Restrict the data volume and use encrypted IFC backups.

## `ApplicationSection.tsx` and `NotificationSettingsPanel.tsx`

Each panel checks its own action grant; without any of them the section is view-only.

- **Application defaults and sign-in alerts** (`settings.application.manage`): public app URL, technology stack, monitored ASNs, failed-login alerts (recipients, threshold 2–100, window 1–60 minutes). `GET`/`PUT /application-settings`.
- **Branding** (`BrandingPanel.tsx`, same action): organization/application names, separate dark-/light-background logos, a favicon, app/module icons, department/module labels, brand colors, and PDF classification/footer. `GET /system/branding` is public for pre-auth rendering; `PUT /system/branding` requires the Settings & Admin page, Application Settings tab, and `settings.application.manage`. PNG/JPEG/WebP/SVG uploads are limited to 512 KiB each; SVG must pass the server's static-content validation. The favicon updates the browser tab and the clickable top-left home link; theme and risk/status colors are unchanged.
- **Notification destinations and cloud status** (same action): risk/daily-brief recipients, Remedyforce, NOC notify/on-page, IT/network on-page, crime alert SMS/email, and the SAP tenant status feed URL. Each field shows whether its value comes from the environment or the database. Only edited fields are saved (`PUT /application-settings/integrations`); **Reset to environment** (confirmed) clears the saved overrides.
- **Risk-scoring overrides** (`risk.scoring.manage`): scoring mode, baselines, criticality/lethality overrides, offsets, countermeasures. `GET`/`PUT /application-settings/risk-scoring`.
- **Scheduler timing** (`settings.scheduler.manage`): every registry job with its interval, daily, or weekly schedule, bounds, and enabled state; refreshed every 30 seconds. Edited jobs are marked **Unsaved** and saved one at a time (`PATCH /application-settings/scheduler/jobs/{key}`); unedited jobs keep following the server. A status dot shows whether the worker has applied the latest revision. Escalation cannot be disabled.

**Risk-scoring overrides** and **Scheduler timing** also provide **Export CSV**, **Template**, and **Import CSV**.

Risk scoring uses `setting,value` rows. The template includes every setting with a blank value; a blank value keeps the saved setting. The browser checks filled rows for a known setting, mode, and range, then sends one `PUT /application-settings/risk-scoring` with the current values.

Scheduler timing uses `key,label,schedule_type,every_value,unit,run_at,weekday,enabled`. The template lists every job key; `label` is ignored. Blank cells keep current values. The importer rejects unknown keys and malformed values before saving.

The importer saves each changed job in turn with `PATCH /application-settings/scheduler/jobs/{key}`. The server checks bounds. If a job is rejected, the import stops and names it; earlier jobs remain saved.

Saving application or risk settings also refreshes the dashboard queries that read them.

## `ArcgisIntegrationSection.tsx`

The ArcGIS integration tab uses the Application Settings tab grant. Editing also requires `settings.application.manage`.

It configures the fiber network's SQL Server target and write-only SQL password, tests the connection, accepts point/cable schema and table names, discovers columns, maps required ICM roles, and selects optional fields. All SQL Server queries run in the Fiber Gateway service. See [`ArcgisIntegrationSection`](ArcgisIntegrationSection.md).

## `UsersSection.tsx`, `RoleEditor.tsx`, `RoleWizard.tsx`, and `RoleGrants.tsx`

Capabilities are checked separately: `identity.users.manage`, `identity.roles.manage`, `identity.recovery.review`, `identity.recovery-email.approve`; each query runs only with its grant.

- **Invite an individual** (email required, link expires in 24 h, 72 h, or 7 days; the registration link is shown for manual sharing) and **Create a display account** (email optional, 12+ character initial password). Only `system.admin` holders can assign elevated roles; others see only the roles the server lists as assignable.
- **Account directory:** search and filter by account type and status (including recovery email missing). Account type changes from its select; **Roles** is a searchable multi-select whose changes call `PUT /user-admin/users/{username}/roles` (several roles per user; access is their union). Non-administrators cannot change accounts holding a role they may not assign. Removing the last active `system.admin` holder is refused (409). Row actions: edit details (dialog), disable (confirmed) or reactivate, revoke sessions (confirmed), and administrator password reset (dialog; display accounts, or any account for administrators; revokes sessions).
- **Pending invitations:** resend or revoke (confirmed).
- **Account security requests:** password-reset and recovery-email change reviews. Approving a reset needs a verified email on an individual account; denying needs a reason; nobody can review their own request.
- **Role & permission editor** (`RoleEditor`): edit an existing role (with no role selected it shows a prompt). Page, tab, action, and site-type permissions are chosen by ID (labels and IDs shown) per category with counts and a filter, from `/permissions/catalog` and `/user-admin/site-types`. Site types no longer in the catalog stay listed so they can be removed; stored permission IDs the catalog no longer has are shown in a notice and kept. The backend rejects permission escalation. With `identity.roles.delete`, a confirmed **Delete role** button appears for custom roles; the server refuses roles still assigned or named by pending invitations, and built-in roles show no button.
- **New role wizard** (`RoleWizard`, opened by **New role**): The dialog gathers role details in steps.
  1. Enter a name of 1–64 characters. Names must be unique, ignoring case.
  2. Choose pages.
  3. For each page, choose its tabs and page actions. For example, AIOps RCA offers Run RCA Analysis and Dispatch RCA Tickets. Operational Email offers send, schedule, and template management.
  4. Choose other permissions, grouped by catalog group, and site types.
  5. Review the summary. It lists each page's tabs and actions, other permissions, and site types. It warns about pages with tabs but none selected, roles with no pages, and full administrative access.

  The wizard saves nothing until **Create role** calls `POST /user-admin/roles`. **Cancel**, Escape, or closing the dialog discards the draft. **Back** keeps the choices. Removing a page also removes its tabs and page actions. After creation, the editor selects the new role.
- Permissions and site types the current user does not hold are shown disabled in both the wizard and the editor (administrators can grant everything); the server enforces the same rule.
- `RoleGrants.tsx` holds the shared `RoleRecord`/`Catalog` types, tab-group maps, and the `GrantGrid`/`GrantGroup`/`GrantOption` checkbox components. The wizard maps catalog action groups to pages in `GROUP_PAGES` (plus `ABILITY_PAGES` overrides); an action in no mapped group appears under Other permissions.

## `AuditLogSection.tsx`

Loads the newest `account_audit_events` from `GET /audit-log` in cursor pages of 100.

Category chips filter Account, Settings, Resources, Email, and Page views. Page views are off by default. A user selector also filters on the server, so paging skips hidden events. The user list comes from loaded events and stays fixed while a user is selected.

Search covers actor, page/tab, event type, and details for loaded events. Consecutive events by the same user and event type within 30 minutes collapse into one expandable row. It shows the count, time range, and up to three pages.

A disclosure shows each structured detail object as text, not HTML. `Layout` records page/sub-tab visits through `POST /audit-log/access`; the API checks the authenticated user's page and restricted-tab grants.

The section requires `page.admin` and `tab.admin.audit-log` or `system.admin`.

## `BackupSection.tsx`

Requires `backup.manage`.

- **Encrypted full backups:** list (`GET /admin/backups`), create (`POST /admin/backups`), download via a short-lived link, and delete manual or pre-restore backups (confirmed). A warning appears until backup encryption keys are configured (`GET /admin/backups/status`).
- **Restore:** upload a `.nocbackup` to stage it (`POST /admin/backups/staged`, with upload progress and console diagnostics); staged packages refresh every 1.5 s while the migrator prepares them. **Restore now** requires typing the stage id, then `POST /admin/backups/staged/{id}/restore` returns a restore id that is stored in `localStorage` so progress (`POST /restore-status`, every 1.5 s until complete or error) resumes after navigation or reload. A 404 means no saved status and clears the stored id. The outcome is announced once with a persistent toast; the panel shows the restored table count and safety backup, and can be dismissed.
- The restore ID being tracked is kept in `localStorage` under `RESTORE_ID_KEY` (`noc_restore_id`, exported by `restoreId.ts`), so status polling resumes after navigation or reload; [`AdminPage`](../AdminPage.md) reads the same key to reopen Backup & restore.
- **Legacy partial data migration tools** (collapsed): legacy JSON downloads and three imports (4-collection restore, model export import, `.db` row import), each confirmed.

## `DangerSection.tsx`

Database actions require `danger-zone.execute`; **Clear SolarWinds alerts** and **Clear timeline events** require `aiops.data.clear` instead (their routes check the Settings & Admin page, `tab.admin.danger`, and `aiops.data.clear`). Each row shows only with its permission, and every action confirms in a dialog.

- **Clear tables:** choose any of Articles, Cloud outages, RSS feeds, Scoring keywords, or Monitored locations (also deletes site contacts); type `CLEAR`; `POST /admin/nuke` with the selected model names.
- **Clear operational data:** crime incidents, weather data (hazards, cached hazard layers, site SPC risk reset), all SolarWinds alerts, all timeline events — each requires typing `CLEAR` — and **Run retention cleanup** (the scheduled retention job, run now).
- **Delete a single record:** Keyword, RSS feed, or Saved report by ID (`DELETE /admin/record`).
