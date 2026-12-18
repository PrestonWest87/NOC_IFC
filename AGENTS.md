# NOC Intelligence Fusion Center — Agent Instructions

## Overview

Enterprise intelligence HUD for Network Operations Centers. Ingests RSS feeds, weather/telemetry data, crime incidents, and SolarWinds alerts. Processes through an AI-powered correlation engine with CIS scoring, generates risk briefs, and provides real-time visualization via a React SPA with WebSocket updates.

The decoupled FastAPI + React SPA is on `architecture/monolith-to-decoupled`. The `dev` branch now carries the C# API, Worker, Webhook, EF Core persistence, and React SPA after the user-directed merge of `feature/ef-core-persistence`.

`dev-cis` is the published integration branch for CIS/contextual RSS scoring, RBAC from `dev-perms`, and the Fiber Incident Console from `feature/ICM`; that integration has now been merged into `dev`. Keep `dev-c` isolated. ICM routes/UI use stable permission IDs, and Fiber permissions are not seeded to analyst/custom roles by default.

Automated tests under `tests/` are local-only and intentionally excluded from version control by user request. Do not stage or re-add test files unless asked.

## C# Runtime on `dev`

On `dev`, the C# API, Worker, and Webhook plus the React frontend run through tracked `compose.yaml`, which includes `compose.dev-c.yaml` (the file keeps its original name). The legacy Python runtime and migration tooling are removed. EF Core migrations under `src/NocIfc.Infrastructure/Persistence/EntityFramework/Migrations/` own the SQLite schema; the one-shot Compose `migrate` service (`src/NocIfc.Migrator`) creates, adopts (Alembic `20261125_0025`), or migrates the database and seeds defaults before the other hosts start. Never edit or regenerate the baseline migration or `alembic_20261125_0025.schema`. See `README_DEV_C.md` for the conversion record.

The tracked Compose files on `dev` default to the isolated project `noc-ifc-dev`, `./data-dev` storage, and host ports 8102 (API), 8099 (webhook), 8503 (web), and 5174 (Vite HMR). A checkout's `.env` may override `COMPOSE_PROJECT_NAME`, `NOC_DATA_DIR`, and `NOC_*_PORT`; `.env.example` carries the dev defaults. Keep `main`'s production Compose layout and `./data` storage isolated; do not copy dev's defaults to `main` without a user request.

### Completed Implementation Plan — EF Core schema ownership (`feature/ef-core-persistence`)

- [x] Scaffold the EF Core model from the Alembic `20261125_0025` schema; keep EF writes in the existing storage conventions (date format, app-side defaults from `contracts/column_defaults.json`, on-update timestamps).
- [x] Add a hand-checked baseline migration that recreates the Alembic schema exactly, with an embedded normalized schema snapshot and adoption of existing Alembic databases without schema or data changes.
- [x] Port bootstrap seeding to `DatabaseSeeder`; add `NocIfc.Migrator` (migrate/seed and offline `restore`), the Compose `migrate` service, EF-based readiness, and backup/restore migration of staged packages.
- [x] Remove `migrations/`, `src/core/`, `src/models/`, `tools/offline-python/`, and `alembic.ini`; update Documentation.
- [x] Verify 307 .NET tests, the backend Docker build, adoption of a live-shaped database through Compose, offline restore of a Python-era backup, and that the Python `main` release still starts on an adopted database.

## Active Implementation Plan — Role-Based Access Control (`dev-perms`)

**Implementation branch:** `dev-perms` (from `dev`). Spec Kit artifacts: `specs/001-rbac-permissions/`. Replaces the single-role, name-based administrator model with RBAC: stable permission IDs, multiple roles per user, `system.admin` as a permission, eleven delegable administration areas, and the Operational Email view/send/schedule split. Production cutover migrates a copy of the production database with this release and hot-swaps it; the untouched original is the rollback path, and the agent has no production access.

- [x] Catalog IDs, `EffectiveAccess`, and the frozen `RbacLegacyPermissionMap` (with `RetiredLegacyKeys`).
- [x] `ConvertToRoleBasedAccess` migration (forward-only; native column drops) with the `DatabaseMigrator` preflight; ID-based seeding; equivalence tests on EF and adopted Alembic databases.
- [x] Session resolver, identity stores, multi-role assignment, delegation, last-administrator floor, role/assignment auditing, and denial logging.
- [x] Every HTTP route, the WebSocket hub, and inline application checks on IDs; former administrator-only routes on area abilities.
- [x] Frontend on `permissions`/`roles`, ID-based role editor, multi-role user editor, Operational Email send/schedule gating.
- [x] Canonical and per-file documentation updated; `dotnet test`, web build, and migration of a `data-dev` copy verified.
- [x] Permissions audit follow-up: Resource Allocation tabs, `reports.library.manage`, `logbook.roles.all`, route/UI mismatches fixed, duplicate `/threat` SIEM routes removed, and the `GrantRbacFollowUpPermissions` data migration so existing roles keep access.
- [ ] Operator-run production cutover rehearsal (`Documentation/MAINTENANCE.md#role-based-access-cutover-rehearsal`); extend `RetiredLegacyKeys` from its stored-string inventory if needed.
- [x] Feature-area moderators: catalog `areas`/`area`/`shared`/`elevated`, `<area>.admin` moderator permissions, catalog-driven protected accounts, area-scoped role assignment, no new elevated grants by non-administrators (plan: `~/dev/noc-ifc-area-admin-roles-plan.md`). No roles seeded.
- [ ] Merge with `dev-db-opt` (it has an unmerged migration and a new Administration Retention section that needs a permission).

## Active Implementation Plan — Email Simplification (issue #3)

**Implementation branch:** `dev`. Scope is GitHub issue #3 as amended by its review comment: all 11 Operational Email templates stay (Fiber Maintenance remains separate from Maintenance Notice), Fiber Outage ONPAGE is a one-shot page outside the outage thread, Operational Email recipients stay uncapped, and the Gmail sender is removed. `NocOnpageEmail`/`ItnetworkOnpageEmail` (automatic escalation group addresses) and the `SmtpRecipient` fallback stay.

- [x] Phase 1: Remove the Gmail sender, provider switch, Gmail settings UI, and `system_config` Gmail/provider columns (new EF migration); keep delivery `smtp_provider` history.
- [x] Phase 2: Use `RemedyforceTicketEmail` for manual AIOps tickets, consolidate account-email `QueueEmail()` copies into one sender, and share one recipient parser. Operational Email had a 100-per-field count cap and a 5,000-character field bound; both are removed (200,000-character request bound remains). Report broadcasts keep their deliberate 20-recipient limit.
- [x] Phase 3: Replace browser-built `/email/send` with server-built Regional Grid sitrep endpoints (`/email/regional-sitrep`, `/email/hazard-sitrep`); the briefing and notes are sent as text and rendered as safe Markdown on the server.
- [x] Phase 4: Stop linking outage Update/Resolution to Fiber Outage ONPAGE. ONPAGE deliberately keeps circuit-scoped BCC, which protects carrier circuit confidentiality.
- [x] Phase 5: Share one HTML card (`EmailLayout.Card`) across the three brief emails and custom reports. Operational Email (carrier-facing plain layout), the Daily Fusion report, and sitreps keep their own formats.
- [ ] Phase 6 (blocked): Fold hidden legacy template fields into current fields with an idempotent data migration and remove them from the catalog. Needs a read-only check of production `operational_emails.fields_json` first; local databases contain no linked Operational Email history.
- [x] Phase 7: Pin recipient routing per template with tests, make routing template data (`OperationalEmailRouting`, `CircuitScopedBcc`), remove unreachable branches and the unused `NetworkOrderBcc` flag, and have the UI read `routing`/`circuit_scoped_bcc`. The two BCC splitters stay separate: grouped messages keep matched recipients on the company message while single messages move them to copies, so merging would change delivered envelopes.
- [x] Phase 8: Move linked follow-up editable fields onto each template definition. Not done, by decision: merging the two source-list endpoints (they already share one store query, so aliases would add code) and extracting the composer follow-up hook (large UI rewrite without UI tests; do it with browser verification).
- [ ] Each phase: `dotnet test`, web build, migrate against a `data-dev` copy, docs updated, commit on `dev`.

## Historical Implementation Plans — Operational Email and Settings

The completed checklists below record the Python-era `dev` work. That runtime was replaced on this branch by the user-directed C# merge on 2026-12-01; use the current runtime guidance above and the C# documentation below.

**Implementation branch:** `dev`, based on the clean `origin/main` commit and published as `origin/dev`. Keep this feature on `dev` only; do not merge it into `main` or `architecture/monolith-to-decoupled` without a later user request. Preserve the unrelated untracked integration-plan documents in the worktree. The dev Compose project is `noc-ifc-dev`, uses `./data-dev` and Docker's built-in `bridge` network, and publishes host ports 8102 (API), 8099 (webhook), 8503 (web), and 5174 (Vite HMR).

- [x] Confirm the `dev` branch starts at `origin/main`, preserve untracked docs, and publish `origin/dev`.
- [x] Add persistent editable template defaults, message/delivery history, bounded attachment storage, BCC envelope handling, and one-time/daily/weekly scheduled delivery.
- [x] Add the top-level Operational Email page and blanket page authorization; keep shared template-default editing administrator-only and leave non-admin role grants explicit.
- [x] Verify dev port mappings, host-gateway proxying on the built-in bridge, and isolated `data-dev` storage alongside the existing stack.
- [x] Run Python/migration/API and frontend/Compose checks, update reference docs, and review the diff.
- [x] Commit intended source only and push the completed `dev` changes.

### Operational Email Enhancements — Active

- [x] Enable BCC for supported Operational Email templates while preserving existing alert/report email behavior; After-Hours ONPAGE is To-only and Fiber Maintenance uses company-specific To/Cc routing.
- [x] Add fiber maintenance notice details (A/Z locations, circuit IDs, impact choice, departmental impact) and linked repeatable outage updates/resolution notices.
- [x] Default event time labels to application-local `CST`/`CDT`; send Morning Report from the latest Global Dashboard shift analysis as-is.
- [x] Add administrator-managed signatures with default/optional selection and immutable sent/scheduled snapshots.
- [x] Update migration, API/UI/source docs, local-only tests, and verify fresh/existing SQLite upgrades, Python suite, frontend/container builds, and dev Compose health.
- [x] Review and push intended source/docs only to `dev`; preserve unrelated untracked integration-plan documents and keep test files unstaged.
- [x] Scope circuit-bearing Fiber BCC copies to each recipient's Fiber-contact company; unmatched/unlisted recipients retain the rest of the message in circuit-free send/schedule snapshots.
- [x] Add the snapshot flag migration, update Operational Email docs/UI, and verify BCC scope behavior plus SQLite migration and frontend/API builds.
- [x] Remove unused status prompts from Fiber Outage Follow-up/Resolution and add optional Rcount, Maps URL, and Closest Hand Hole fields to Fiber Outage ONPAGE.
- [x] Send at most one circuit-free BCC copy per address for each grouped send/schedule, including linked follow-ups.
- [x] Conditionally refresh only untouched shipped email bodies, update docs, and verify SQLite migration, BCC/composer behavior, API/web builds, compilation, and diff checks.

### Operational Email Cc Defaults and Maintenance Start — Completed

- [x] Add administrator-configurable Fiber Maintenance default Cc, always include active Global From, and keep per-message Cc editable; verify Maintenance Complete defaults remain editable and combine with source Cc.
- [x] Add Maintenance Start linked to a successfully sent Maintenance or Fiber Maintenance notice, carrying over source fields and recipients.
- [x] Update API/UI/source documentation and local-only tests; verify 241 Python tests, API/web image builds, docs contracts, and `git diff --check`.

## Active Implementation Plan — Settings Email Contacts and Network Orders

**Implementation branch:** `dev`. Keep this user-directed feature on `dev`; do not merge it into `main` or `architecture/monolith-to-decoupled` without a later request. Preserve unrelated untracked integration-plan documents and keep local-only tests unstaged.

- [x] Add Fiber and ONPAGE email contact directories and an A/Z network-order/circuit reference table with an additive SQLite migration.
- [x] Add the Email Contacts and Network Orders & Circuits Settings tabs, explicit tab grants, read endpoints, and administrator-only table replacement endpoints.
- [x] Add separate CSV import workflows for Fiber contacts, ONPAGE contacts, and network-order/circuit records.
- [x] Add CSV downloads for Fiber contacts, ONPAGE contacts, and Network Orders/Circuits, retaining display order and associated circuit IDs.
- [x] Validate row fields, bounds, single email addresses/phones, preserve display order, and audit replacements without storing contact values in audit details.
- [x] Add reciprocal multi-select associated circuit/network-order IDs and preserve optional links in CSV merge imports. Operational Email now includes only the immediate associations of explicitly selected records, without traversing links from auto-included records.
- [x] Update API, permission, schema, Settings UI/source documentation, and local-only service/API/migration tests.
- [x] Add the association migration and tests; verify fresh/existing SQLite migrations, settings/email service and API tests, documentation contracts, frontend/API container builds, and `git diff --check`.
- [x] Keep the feature on `dev` and preserve unrelated untracked integration-plan documents and local-only tests.

## Active Implementation Plan — Operational Email Composer Updates

**Implementation branch:** `dev`. Keep this user-directed feature on `dev`; do not merge it into `main` or `architecture/monolith-to-decoupled` without a later request. Preserve unrelated untracked integration-plan documents and keep local-only tests unstaged.

- [x] Add Risk and Disruption fields, maintenance ticket title, date/time pickers, Fiber MOP placeholder choices, and Fiber Outage Location labeling.
- [x] Add authorized contact/Network Order reference loading, multi-order A/Z/company/contact autofill, editable manual fields, and Fiber Outage/Resolution contact BCC handling; keep standard Maintenance Notification without Network Order autofill.
- [x] Make After-Hours ONPAGE multi-select ONPAGE contacts for To only and reject Cc/Bcc on the server.
- [x] Format calendar-selected timestamps as `MM/DD/YY HH:MM AM/PM`; planned maintenance windows append the current CST/CDT label, while other fields add it only where their template includes the timezone placeholder.
- [x] Split Fiber Maintenance immediate and scheduled delivery by selected circuit company; send matched contacts in To, Global From in Cc, omit BCC, isolate each group's circuits/A/Z/contact details, and reject any unmapped company before delivery.
- [x] Add conditional default-refresh migration and update API, UI, migration, and user documentation.
- [x] Add local-only service/API tests and update source docs; verify 32 Operational Email tests, eight documentation contracts, API/web container builds, and `git diff --check`.
- [x] Review and push intended source/docs only to `dev`; preserve unrelated untracked docs and keep tests unstaged.

### Operational Email date controls and Expected impact — Completed

- [x] Use calendar/time controls for Operational Email timestamps and combine Maintenance Notification's operational and departmental impacts into one Expected impact field, carrying legacy values into linked Start/Complete messages.
- [x] Refresh untouched shipped template bodies with migration `20261123_0023`, preserve customized defaults, update docs, and verify 41 Operational Email tests, 18 migration tests, API/web container builds, and Compose configuration.
- [x] Push the intended change to `origin/dev`; leave unrelated README/integration-plan work and local-only tests unstaged.

### Maintenance Complete circuit details and email emphasis — Completed

- [x] Carry Fiber Maintenance Network Orders/Circuit IDs and paired A/Z locations into Maintenance Complete composer fields and linked-message snapshots, including company-scoped grouped notices.
- [x] Bold structured network-order/circuit identifiers in the shared Operational Email HTML alternative while retaining the plain-text body; verify the 42-test Operational Email suite, including single and grouped sources.
- [x] Update the Operational Email API/user/module references and verify the local-only Operational Email suite and API/web builds.

## Active Implementation Plan — Gmail Sender and Microsoft 365 Status

**Implementation branch:** `dev`. Keep this emergency integration update on `dev`; preserve unrelated untracked integration-plan documents and keep local-only tests unstaged.

- [x] Keep the existing SMTP relay and Gmail OAuth2 profile side by side; add an active-provider switch, secret-safe settings reads, a send-test route, and sender-provider history snapshots.
- [x] Route all outbound mail, including risk alerts and scheduled Operational Email, through the selected profile while preserving existing SMTP behavior by default.
- [x] Poll Microsoft's public service-health RSS feed, track poll freshness/last-good incidents, and show incident status per Outlook/Exchange, Teams, SharePoint, OneDrive, and related Microsoft 365 services under Cloud Services.
- [x] Add an additive SQLite migration and update API, UI, migration, schema, worker, and user documentation.
- [x] Run 223 Python tests, Python compilation, frontend/API image builds, OpenAPI/docs contracts, and `git diff --check`; preserve unrelated untracked integration-plan documents and keep tests unstaged.

## Completed Implementation Plan — User, Permissions, and Application Settings

**Implementation branch:** `main` (user-directed). `origin/main` was pulled before work began and was already up to date. Keep this checklist current as work progresses. After implementation and verification, merge/synchronize `main` into `architecture/monolith-to-decoupled` and verify both branches contain the same intended changes. Do not force-push.

### 0. Branch and baseline

- [x] Confirm the working tree is clean on `main` and pull `origin/main`.
- [x] Record this implementation plan in `AGENTS.md`.
- [x] Record baseline Python tests and frontend production build results: `python3 -m unittest discover -v` attempted 17 tests but all errored because local Python lacks `pydantic_settings`; `npm run build` passed with existing >500 kB bundle chunk warnings.
- [x] Inventory the route-to-page/action/tab/site-type permission matrix and user/scheduler data migrations.

### 1. Permissions and error reporting

- [x] Create one canonical permission catalog for pages, tabs, actions, and descriptions; preserve or explicitly migrate existing role grants.
- [x] Add distinct grants for report generation, email sending/broadcasting, risk-score overrides, scheduler management, user management, recovery review, and recovery-email approval.
- [x] Enforce permissions server-side across sensitive RCA/email/settings endpoints, category mutations, tab routes, and user-scoped data.
- [x] Require AIOps Active Board access for WebSocket data; filter site data by the connected user's allowed site types; authorize WebSocket commands and revalidate sessions.
- [x] Remove startup logic that silently unions broad analyst grants. Migrate built-in roles without granting new sensitive permissions by default.
- [x] Standardize structured 401/403 responses and frontend messaging. A 403 retains the session and identifies the missing permission; a 401 may clear the session.
- [x] Add API and WebSocket authorization tests for allowed, denied, and administrator/reviewer cases.

### 2. Account model, invitations, and access history

- [x] Add account type (`individual` or `display`), nullable normalized email, active status, creation time, last sign-in, and last activity fields.
- [x] Require email for individual invitations; allow administrator-created display accounts without email. Keep email optional in the database to support display accounts.
- [x] Add additive compatibility migrations for existing account schemas. Existing email-less accounts are individual until classified; display accounts are exempt.
- [x] Implement user-requested email changes as pending requests requiring user-administrator approval and mailbox verification.
- [x] Record durable last sign-in and last activity. Throttle activity updates once per five minutes and display both timestamps in America/Chicago.

### 3. Administrator-reviewed account recovery

- [x] Add permission-based recovery reviewers and notify eligible reviewers who have a verified email address.
- [x] Add a user-admin queue to approve or deny password-reset requests and recovery-email changes, including reviewer, timestamp, and decision reason.
- [x] On reset approval, email a hashed, expiring, single-use reset link; rate-limit requests and revoke sessions after reset.
- [x] Keep public responses generic. Accounts without approved recovery email, including display accounts, use administrator-assisted recovery.
- [x] Add service and HTTP tests for recovery-email submission, reviewer notification, approval, mailbox verification, no-reviewer feedback, and bootstrap-admin setup, alongside reset approval/denial, expiry/replay, email-less accounts, self-approval denial, and session revocation.

### 4. Users & Roles redesign

- [x] Replace the form-card layout with a searchable/filterable directory showing identity, account type, role, status, recovery-email state, last sign-in, and last activity.
- [x] Provide separate “Invite Individual” and “Create Display Account” flows, plus pending-invitation management.
- [x] Add profile edits, role/account-type changes, disable/reactivate, session revocation, administrator-assisted reset, and recovery/email-request actions.
- [x] Show individual users without approved recovery email a persistent prompt; display accounts are exempt.
- [x] Extract user-management components from `SettingsPage.tsx` and use accessible status/error messages.

### 5. Application Settings and dynamic scheduler

- [x] Add an Application Settings tab with separately permissioned sections for risk scoring, scheduler timing, and global application settings.
- [x] Move global/internal risk overrides, baselines, offsets, countermeasures, application links, and failed-login alert settings out of Dashboard/AI & SMTP.
- [x] Replace delegated broad config writes with validated category-specific APIs and action permissions.
- [x] Add a scheduler job registry with defaults, supported schedules, America/Chicago timezone, and safe per-job bounds; persist and expose settings.
- [x] Dynamically reload scheduler settings without restart while preserving in-flight/non-overlap behavior and startup-run policy. Escalation cannot be disabled or configured below its 1-minute minimum.
- [x] Consolidate the separate Daily Fusion report scheduler into the main scheduler.
- [x] Add scheduler validation, runtime reload, and authorization tests.

### 6. Dead-code and efficiency audit

- [x] Confirm repository-only dead-code candidates: removed unused `BidirectionalCommands`, `get_user_by_username`, `Layout.showProfile`, and unreferenced Streamlit dependencies. Retained `/aiops/*` endpoints for external compatibility.
- [x] Make Settings queries permission- and tab-aware; resolve user/session/role grants in one database session without a stale permission cache.
- [x] Profile-independent cleanup is limited to confirmed candidates; update documentation. Broader performance rewrites remain measurement-driven.

### 7. Verification and branch synchronization

- [x] Test upgrade from an existing SQLite schema and startup with a fresh SQLite database. PostgreSQL service was unavailable for an integration run.
- [x] Run final verification on both branches: `DATABASE_URL=sqlite:// /tmp/opencode/noc-venv/bin/python -m unittest discover -v` (59 tests passed), Python `compileall`, and `web/npm run build` (passed; existing >500 kB chunk warning).
- [x] Review `git status`, `git diff`, and `git diff --check` on `main`; no whitespace errors remain.
- [x] Mirror verified `main` changes into the `architecture/monolith-to-decoupled` worktree, run the same checks there, and verify tracked-tree and untracked-source parity.

---

## Completed Implementation Plan — Startup Migrations and Efficiency

**Implementation branch:** `main` (user-directed). Its progress log was removed from `Documentation/` with the Python runtime; read it at `git show ccb1635:Documentation/history/main/IMPLEMENTATION_LOG_EFFICIENCY_AND_MIGRATIONS.md`. Verified changes are synchronized to `/tmp/opencode/noc-arch` (`architecture/monolith-to-decoupled`) and parity-checked. This historical main-branch plan is not the active C# runtime guide.

- [x] Confirm clean `main` worktree and record the implementation plan/log.
- [x] Add Alembic startup migration runner, SQLite lock, and legacy adoption revision; run migrations before pragmas, seeds, API readiness, or jobs.
- [x] Preserve production Elasticsearch and ML training/scoring behavior.
- [x] Finish SQLite-only documentation and Python/frontend dependency cleanup.
- [x] Finish bounded analytics, DataFrame removal, and batched ingestion paths.
- [x] Run fresh/legacy/partial/concurrent migration tests, the 77-test Python suite, compile checks, and frontend build/audit.
- [x] Review the main diff/status, update the progress log, and pass `git diff --check`.
- [x] Mirror verified changes to the architecture worktree, run checks there, and verify parity.

---

## Completed Implementation Plan — Encrypted Full Backup and Restore

**Implementation branch:** `main` (user-directed). Full snapshots are stored under the shared `./data/backups` volume; `.env` remains external. Verified changes are synchronized to `/tmp/opencode/noc-arch` after main-branch checks.

- [x] Add AES-256-GCM authenticated full SQLite/model packages, key rotation support, checksum/manifest validation, byte bounds, manual retention, and three scheduled backups.
- [x] Add administrator APIs/UI for backup management, large streaming downloads, validated restore staging, and progress-monitored UI restore; retain and label legacy partial tools.
- [x] Add UI-managed maintenance restore with cross-container writer quiescence, pre-restore backup, migration compatibility, atomic DB/model installation, rollback, and restored-session/link invalidation; retain the offline CLI fallback.
- [x] Add the auditable registration-invite revocation column/migration and persistent, atomically written ML model path.
- [x] Run the Python 3.11 container suite (97 tests), `compileall`, API and frontend image builds, Nginx config test, Compose validation, and `git diff --check`.
- [x] Mirror verified changes into the architecture worktree and verify source parity.

---

## Implementation Plan — Monitored Site Contacts and ONPAGE Email Context

**Implementation branch:** `main` (user-directed). Contacts are stored in a separate one-to-many table, managed by administrators, and shown only as reference text in automatic ONPAGE email bodies; they are not email recipients.

- [x] Add an additive SQLite migration and `MonitoredLocationContact` model with optional name, phone, email, and stable display order.
- [x] Add administrator-only contact read/replace APIs; keep contact details out of shared location payloads.
- [x] Add frontend and server-side validation for optional names, single email addresses, international-style phones/extensions, field bounds, and contact-count bounds.
- [x] Add a multiple-contact editor in Settings → Facilities and place contacts after the target SLA in eligible automatic ONPAGE bodies.
- [x] Preserve contacts for same-name sites in location replacement imports and clean them up when sites are explicitly removed.
- [x] Add local-only migration, API, service, validation, and escalation tests; update API, schema, migration, escalation, UI, and source-reference documentation.
- [x] Verify the 144-test Python suite, Python compilation, API image build, frontend production build, and documentation contracts; OpenAPI reports 178 paths / 191 operations.
- [x] Mirror verified changes to `architecture/monolith-to-decoupled` and verify parity on both worktrees.

---

## Implementation Plan — Internal Brief and Shift Summary Reliability

**Implementation branch:** `main` (user-directed). Production logs supplied by the user show Qwen chat requests returning empty content; the test worktree's unavailable local AI is not treated as production evidence.

- [x] Trace the internal-brief path where `AI failed to process batch.` reached synthesis and failure text was saved as a successful report.
- [x] Require all internal and shift-summary map batches to succeed; reject empty responses and explicit incomplete/skeleton report notices.
- [x] Preserve the last successful internal brief on failure, hide known legacy failure notices from dashboard reads, and reject broadcasts of them.
- [x] Correct end-of-day/week log scopes to include all shift periods and exclude prior generated rollups; isolate LLM work in its own session and label the source-only fallback.
- [x] Bound shift-log text and adapt map batch size to the configured model context; cache unknown Ollama context metadata briefly and recognize Qwen 3 metadata keys.
- [x] Add local-only internal-brief, Ollama context, shift/EOD/EOW, authorization, and failure-path tests; update API, data-flow, scheduler, service, and UI documentation.
- [x] Run the 157-test Python suite on both worktrees, Python compilation, frontend production build, and Docker Compose build/restart; verify healthy local services, clean `git diff --check`, and matching changed-file contents across `main` and `architecture/monolith-to-decoupled`.

---

## Implementation Plan — Regional Weather Freshness and US Map Reliability

**Implementation branch:** `main` (user-directed). NWS alerts poll centrally every 60 seconds. Coverage includes Arkansas and the 50-mile outward border strip across all six Arkansas neighbors: Louisiana, Texas, Mississippi, Missouri, Oklahoma, and Tennessee. The map basemap is contiguous-US-only, with live hazard layers loaded on demand.

- [x] Add a versioned local contiguous-US basemap and regional county geometry; use the latter for accurate geospatial filtering and buffer calculations.
- [x] Split NWS polling from slower regional-hazard jobs; poll one combined seven-state active-alert query every 60 seconds with identifying User-Agent, conditional caching where supported, and non-aggressive backoff.
- [x] Reconcile alert snapshots and CAP update/cancel references; enforce CAP `expires` across active map/log/analytics views while retaining last-good data and exposing feed freshness/errors.
- [x] Extend NWS/USGS/wildfire coverage to the Arkansas 50-mile border corridor; include county/zone-based alerts where polygon geometry is absent and mark any unavoidable state-level fallback.
- [x] Make map data layer/viewport scoped; render local basemap/sites first and avoid unnecessary full-GeoJSON fetches and repeated geometry compilation.
- [x] Add additive migrations, local-only lifecycle/coverage/scheduler/API tests, and update source-aligned documentation.
- [x] Verify Python tests/compile, frontend build, API/container build as appropriate, and `git diff --check`; synchronize verified changes to `/tmp/opencode/noc-arch` and verify parity.
- [x] Both worktrees passed 171 Python tests, compilation, API/web image builds, Compose config, Nginx syntax, and diff checks. The main Compose stack was restarted; API/web/webhook are healthy, the worker is running, and live NWS polling succeeded both at startup and on the recurring schedule (12 source alerts: 1 Arkansas, 2 border-strip alerts).

---

## Implementation Plan — Runtime Integrations and Local LLM Providers

**Implementation branch:** `main` (user-directed). The work started from a clean `main` that matched the freshly fetched `origin/main`. Alert/Elastic database overrides take precedence over `.env` fallbacks; the existing `Action: Manage Application Settings` grant controls the integration editor. AI provider options are OpenAI-compatible, both Ollama APIs, and vLLM.

- [x] Add a compatibility migration, nullable `SystemConfig` overrides, environment fallback resolver, validated integration API, audit entries, and editable notification/Elastic settings UI with write-only Elastic API key handling.
- [x] Route risk, escalation, wildfire, crime, daily-email, and Elastic runtime consumers through dynamic settings; invalidate and retry the process-local Elastic client when appropriate.
- [x] Add persisted provider selection and a shared provider-aware LLM request adapter for OpenAI-compatible, Ollama native/OpenAI-compatible, and vLLM endpoints; add provider-aware local model connection testing and endpoint help.
- [x] Add local-only settings, migration, Elastic client, LLM protocol, endpoint policy, and authorization tests; update source-aligned API/configuration/schema/deployment/UI documentation.
- [x] Fetch/check GitHub `main`; both worktrees pass 184 Python tests, Python compilation, frontend production build, API/web container builds, Compose config, documentation contracts, and `git diff --check`.
- [x] Rebuild/redeploy the test Compose stack; API/web/webhook are healthy, worker is running, and the live SQLite database migrated to `20261105_0008`.
- [x] Synchronize verified source changes to `architecture/monolith-to-decoupled`; confirm changed-file content parity and repeat tests/build/config checks there.

---

## Documentation Index

On `dev`, canonical C# runtime documentation is in [`Documentation/`](Documentation/). Start with [Documentation README](Documentation/README.md), [C# source references](Documentation/src/README.md), and [source-to-doc map](Documentation/CODE_REFERENCE.md). The historical Python runtime reference corpus is not part of the active source tree.

| Document | Contents |
|----------|----------|
| [Architecture](Documentation/ARCHITECTURE.md) | C# hosts, dependency direction, SQLite lifecycle, WebSocket/webhook boundaries |
| [Getting Started](Documentation/GETTING_STARTED.md) | C# migration/bootstrap preparation and isolated dev Compose startup |
| [User Guide](Documentation/USER_GUIDE.md) | Operator workflows in the current React/C# runtime |
| [API](Documentation/API.md) | C# MVC/OpenAPI REST and WebSocket contracts, permissions, and status behavior |
| [Permissions](Documentation/PERMISSIONS.md) | Shared exact page/tab/action/site-type permission contract and enforcement |
| [Database Schema](Documentation/DATABASE_SCHEMA.md) | Shared SQLite schema, indexes, relationships, and retention |
| [Migration Compatibility](Documentation/MIGRATION_COMPATIBILITY.md) | EF migration ownership, Alembic `20261125_0025` adoption, rollback boundary, and retired revision history |
| [Data Flows](Documentation/DATA_FLOWS.md) | C# ingestion, AIOps, reporting, email, regional, and restore paths |
| [Trigger and Action Flows](Documentation/TRIGGER_ACTION_FLOWS.md) | Webhook, scheduler, HTTP, and WebSocket caller-to-effect paths |
| [Services](Documentation/SERVICES.md) | Modular C# application features, ports, adapters, and composition roots |
| [Scheduler](Documentation/SCHEDULER.md) | All 22 C# Worker jobs, timing, startup, reload, and restore behavior |
| [Escalation](Documentation/ESCALATION.md) | AIOps ticket/page policy and persistence boundaries |
| [Webhook](Documentation/WEBHOOK.md) | C# SolarWinds signatures, bounds, queue, persistence, and readiness |
| [Frontend](Documentation/FRONTEND.md) | React routes, state, permissions, WebSocket, and feature pages |
| [Deployment](Documentation/DEPLOYMENT.md) | C# Compose topology, ports, host-side database prep, and environment |
| [Operations Reference](Documentation/OPERATIONS_REFERENCE.md) | Runtime configuration and operator reference data |
| [Maintenance](Documentation/MAINTENANCE.md) | Backups, restore, migration, retention, and release procedures |
| [Troubleshooting](Documentation/TROUBLESHOOTING.md) | API, Worker, database, integration, and UI diagnosis |
| [Documentation Audit](Documentation/DOCUMENTATION_AUDIT.md) | Verified C# source coverage and documentation checks |
| [Conversion Record](README_DEV_C.md) | C# branch decisions, compatibility history, and issue #1 status |

---

## Quick Reference

### Containers

| Service | Tech | Port | Purpose |
|---------|------|------|---------|
| `api` | .NET 10 / ASP.NET Core | 8102 -> 8101 | REST + WebSocket |
| `worker` | .NET 10 Worker | — | Background jobs, email queue, retention, escalation |
| `webhook` | .NET 10 / ASP.NET Core | 8099 -> 8100 | SolarWinds webhook gateway |
| `fiber-gateway` | .NET 10 / ASP.NET Core | none (API's network, 127.0.0.1:8103) | Only process that queries the ArcGIS fiber SQL Server; stateless, called by the API |
| `web` | nginx / Vite | 8503 / 5174 | React SPA / Vite HMR |

### Developer Commands

```bash
# Production build and run
docker compose up --build -d

# Dev mode with Vite hot reload
docker compose --profile dev up --build -d

# Monitor logs
docker compose logs -f worker
docker compose logs -f api
docker compose logs -f web
docker compose logs -f webhook

# Restart single service
docker compose restart api

# Rebuild frontend
docker compose up --build -d --force-recreate web

# Standalone frontend
cd web && npm run dev
```

### Environment Variables (`.env`)

The complete environment template and source mapping are maintained in [`.env.example`](.env.example), [Getting Started](Documentation/GETTING_STARTED.md#environment-configuration), and [the environment reference](Documentation/config/env_example.md). Do not maintain a second abbreviated variable list here.

### Initial Access

- Set `DEFAULT_ADMIN_PASSWORD` before first startup; no hard-coded production password is guaranteed by the current seed logic.
- `DEFAULT_ADMIN_EMAIL` is optional trusted bootstrap configuration. API, worker, and webhook startup can initialize an existing email-less bootstrap admin; administrator-created display accounts can remain email-less.
- Webhook target: `POST http://host:8099/webhook/solarwinds`

### Risk Levels

`GREEN < BLUE < YELLOW < ORANGE < RED`

### Infrastructure Ontology (7 domains)

| Domain | Examples |
|--------|----------|
| `INTERNET` | VSAT, cellular, SD-WAN, modem, radio, ISP link (`PRIMARY_INTERNET` is a normalized compatibility alias) |
| `COMMS_EQUIPMENT` | Firewall, router, switch, AP, gateway, WLC |
| `POWER_SUPPLIES` | UPS, PDU, ATS, battery, generator, HVAC |
| `RTU` | RTU, remote terminal unit |
| `SCADA` | PLC, meter, substation, relay, SEL |
| `COMPUTE` | VM, host, server, storage, SAN, NAS |
| `FACILITIES` | Physical facility/site infrastructure |

### Permission Strings (must match exactly)

`Documentation/PERMISSIONS.md` contains the complete catalog. `contracts/permission_catalog.json` is the shared permission contract: every entry has a stable `id` (stored in `role_permissions` and checked by code, for example `aiops.alerts.acknowledge`) and a `key` (display label). `NocIfc.Application.Features.Identity.PermissionCatalog` adapts it; route attributes and frontend checks use IDs only. Full administrative access is the `system.admin` permission, never a role name. Users may hold several roles; access is the union. Changing an ID requires a data migration; renaming a label does not. `RbacLegacyPermissionMap` is frozen with the `ConvertToRoleBasedAccess` migration. Do not copy a partial grant list into new guides.

### Frontend Routes

| Route | Page | Component File |
|-------|------|----------------|
| `/login` | LoginPage | `web/src/pages/LoginPage.tsx` |
| `/` | DashboardPage | `web/src/pages/DashboardPage.tsx` |
| `/threat-telemetry` | ThreatTelemetryPage | `web/src/pages/ThreatTelemetryPage.tsx` |
| `/regional-grid` | RegionalGridPage | `web/src/pages/RegionalGridPage.tsx` |
| `/threat-hunting` | ThreatHuntingPage | `web/src/pages/ThreatHuntingPage.tsx` |
| `/aiops-rca` | AiopsRcaPage | `web/src/pages/AiopsRcaPage.tsx` |
| `/shift-logbook` | ShiftLogbookPage | `web/src/pages/ShiftLogbookPage.tsx` |
| `/reporting` | ReportingPage | `web/src/pages/ReportingPage.tsx` |
| `/operational-email` | OperationalEmailPage | `web/src/pages/OperationalEmailPage.tsx` |
| `/resources` | ResourcesPage | `web/src/pages/ResourcesPage.tsx` |
| `/admin` | AdminPage | `web/src/pages/AdminPage.tsx` |
| `/account` | AccountSettingsPage | `web/src/pages/AccountSettingsPage.tsx` |
| `/#/keyword-analysis` | KeywordAnalysisPage | `web/src/pages/KeywordAnalysisPage.tsx` |

## Key Files

On `dev`, the active backend source is the C# modular monolith; the Python paths in the historical table below are absent. Current source ownership is documented per file under [`Documentation/src/`](Documentation/src/README.md).

| Active C# path | Purpose |
|---|---|
| `src/NocIfc.Api/Program.cs` | MVC/API composition, middleware pipeline, CORS/OpenAPI, `/ws` route |
| `src/NocIfc.Api/Controllers/` | Feature-scoped REST controllers and request/response adapters |
| `src/NocIfc.Api/Services/` | Restore coordinator, AIOps WebSocket hub, process-local report-generation state |
| `src/NocIfc.Application/Features/` | Use cases for identity, settings, threat, regional, AIOps, dashboard, reports, and email |
| `src/NocIfc.Application/Abstractions/` | Narrow application ports implemented by infrastructure |
| `src/NocIfc.Infrastructure/Persistence/Sqlite/` | Explicit SQLite query/transaction adapters |
| `src/NocIfc.Infrastructure/Persistence/EntityFramework/` | EF Core model, compatibility conventions, migrations, adoption (`DatabaseMigrator`), and seeding (`DatabaseSeeder`) |
| `src/NocIfc.Migrator/Program.cs` | One-shot migrate/seed host and offline `restore` command (Compose `migrate` service) |
| `src/NocIfc.Infrastructure/Integrations/` | LLM, email, Elastic, RSS/CISA/cloud/crime, regional weather and telemetry providers |
| `src/NocIfc.Worker/SchedulerWorker.cs` | Persisted scheduler reload, startup groups, non-overlap, restore coordination |
| `src/NocIfc.Worker/ScheduledJobExecutor.cs` | Mapping of 22 registry job keys to application operations |
| `src/NocIfc.Webhook/Program.cs` | HMAC/body-bounded SolarWinds ingress and queue host |
| `src/NocIfc.FiberGateway/FiberGatewayApp.cs` | Token-protected ArcGIS fiber SQL Server gateway; the API's `FiberGatewayClient` calls it |
| `web/src/` | Retained React/Vite user interface |
| `contracts/permission_catalog.json` | Shared page/tab/action permission contract |
| `contracts/column_defaults.json` | App-side column defaults applied on EF saves |

### Legacy Python path notes (not present on `dev`)

| File | Purpose |
|------|---------|
| `src/api/main.py` | FastAPI app entry, router mounting, WebSocket manager |
| `src/api/routes/*.py` | 18 route modules, including permissions, user administration, application settings, and Operational Email |
| `src/services.py` | Central data-access and domain-service module |
| `src/services/aiops_engine.py` | EnterpriseAIOpsEngine — clustering, patient zero, RCA |
| `src/services/logic.py` | KeywordScorer — keyword-only scoring before the C# conversion |
| `src/services/categorizer.py` | Article categorization (9 regex categories) |
| `src/services/ioc_extractor.py` | IOC extraction (21 rule types across 5 categories) |
| `src/core/db.py` | SQLite-only engine/session + startup migration/bootstrap entrypoint |
| `src/core/migration_runner.py` | Alembic startup runner and cross-process SQLite migration lock |
| `migrations/schema_v1.py` | Frozen first-revision schema snapshot; keep immutable |
| `migrations/versions/` | Versioned baseline adoption and future schema/data revisions |
| `src/core/bootstrap.py` | Conditional role/admin/feed/keyword/system-config seed data |
| `src/core/operational_email.py` | Operational email template defaults, validation, send history, attachments, and persisted schedule queue |
| `src/core/config.py` | Pydantic settings + logging |
| `src/core/runtime_settings.py` | Live database overrides and environment fallback for notification/Elastic configuration |
| `src/core/email_settings.py` | Active SMTP/Gmail sender profile selection for all outbound email |
| `src/core/llm_providers.py` | Supported LLM provider protocols and endpoint URL construction |
| `src/core/paths.py` | Shared persistent SQLite/data/model paths |
| `src/core/backup_manager.py` | Authenticated encrypted full backups, retention, upload validation, and offline restore |
| `src/core/restore_control.py` | Cross-process maintenance marker, API drain counters, and restore progress state |
| `src/core/ui_restore.py` | UI restore orchestration, writer quiescence, and runtime refresh |
| `src/models/schema.py` | 45 SQLAlchemy models |
| `contracts/permission_catalog.json` | Shared page, tab, and action permission contract |
| `src/core/permissions.py` | Python adapter for the shared permission contract |
| `NocIfc.sln` | C# modular backend solution active on `dev` |
| `src/NocIfc.Api/Controllers/` | C# MVC API controllers; keep them thin and call application use cases |
| `src/core/site_contact_validation.py` | Shared server-side validation for optional site contact fields |
| `src/api/routes/settings.py` | Settings reads, including tab-authorized Email Contacts and Network Orders directories |
| `web/src/pages/admin/EmailContactsSection.tsx` | Fiber and ONPAGE email-contact directory editor/read view |
| `web/src/pages/admin/NetworkOrdersSection.tsx` | A/Z circuit and network-order directory editor/read view |
| `web/src/components/SearchableMultiSelect.tsx` | Searchable checkbox multi-select with removable selected chips |
| `src/core/arkansas_coverage.py` | Projected 50-mile Arkansas-border buffer, NWS geocode matching, and CAP active-time filtering |
| `src/core/scheduler_registry.py` | Scheduler defaults, bounds, timezone, and startup policy |
| `src/scheduler.py` | Background job orchestrator and frequency controls |
| `src/webhook_listener.py` | SolarWinds webhook gateway (port 8100) |
| `src/utils/llm.py` | LLM interaction (OpenAI/Ollama), map-reduce brief pipeline |
| `src/utils/mailer.py` | SMTP email sending |
| `src/utils/markdown.py` | Safe Markdown subset rendering for report/email content |
| `src/api/routes/operational_email.py` | Operational Email page API with blanket page authorization |
| `src/utils/risk_alert.py` | Risk level change detection + alerting |
| `web/src/pages/admin/UsersSection.tsx` | User directory, invitation, display-account, and recovery-review management (role grants in `RoleEditor.tsx`) |
| `web/src/pages/admin/SiteContactsDialog.tsx` | Administrator editor and client-side validation for site contacts |
| `web/src/pages/admin/ApplicationSection.tsx` | Risk scoring, scheduler, and global application settings |
| `web/src/pages/admin/NotificationSettingsPanel.tsx` | Notification destinations and Elastic settings editor |
| `web/src/components/ConusMap.tsx` | Local contiguous-US MapLibre basemap shared by operational map views |
| `web/src/pages/DashboardPage.tsx` | Dashboard with brief generation progress polling |
| `web/src/pages/OperationalEmailPage.tsx` | Operational email templates, composition, attachments, schedule manager, and history |

## Scheduler Jobs

`dev` uses the C# registry documented in [`Documentation/SCHEDULER.md`](Documentation/SCHEDULER.md). It contains 22 jobs, and the registry/executor mapping is verified at Worker startup. The former Python scheduler is not present on this branch; do not use the historical `src/scheduler.py` list above to change C# timing.

## Critical Context

- **Keyword scoring**: bootstrap seeds missing default keyword weights without overwriting operator edits. The local article classifier/retraining and Keep/Dismiss feature are retired on `dev`; historical feedback values are inert.
- **compile-map response format**: `[processed_geo, {}, diagnostics, toggled_affected_sites, master_affected_sites, analytics]` — the frontend consumes the six positions by index.
- **Web container has source mount with hot reload** in dev mode: changes to `web/` files reflected instantly via Vite HMR.
- **Brief generation_id persisted in sessionStorage**: survives SPA navigation; polling resumes on return.
- **Current implementation branch:** `dev` carries the C# runtime. Keep its Compose project and `./data-dev` storage isolated from other stacks; synchronize changes to other branches only when requested.

## What's Been Done (Changelog)

### Encrypted Full Backup and Restore
- Full SQLite online snapshots include every database table; legacy packages may also contain the retired article-classifier artifact. New C# snapshots omit it; `.env` secrets remain separate.
- Packages use authenticated AES-256-GCM encryption, checksums, a versioned manifest, and bounded upload/restore validation.
- Manual and pre-restore safety backups are retained independently and labeled separately; scheduled backups run Sundays at midnight Central and retain the latest three.
- Restore can run from the UI through coordinated API/worker/webhook maintenance, with an offline CLI fallback, pre-restore safety backup, migration checks, atomic database replacement, and rollback handling. Legacy classifier payloads are validated but ignored.
- Restored sessions and outstanding registration/reset/recovery-email links are invalidated while request/audit history remains.
- Administrator APIs/UI manage manual backups, downloads, validated staging, and coordinated UI restore; successful restore clears staged packages, while `docker compose run --rm migrate restore <package> --maintenance-confirmed` is the offline fallback.
- The C# backend rewrite removed scikit-learn/joblib article scoring and Keep/Dismiss feedback; persisted historical labels remain inert until any later data-cleanup migration.

### Brief Generation Progress
- Async background thread with 5-stage progress (gathering, cyber_map, phys_map, synthesizing, complete)
- Frontend polls `/dashboard/brief-generation-status` every 2 seconds
- Progress persisted in `sessionStorage` across SPA navigation
- Progress bar with stage message, item counts, percent

### Inline Keyword Weight Editing
- Click `w:N` label on any keyword row → inline number input (1-100)
- Enter/blur saves, Escape cancels
- Frontend + backend validation (1-100)
- `force_reload_scorer()` on edit so changes take effect immediately
- Bulk add also validates weight range

### Shift Logbook
- Layout overhaul, day-stepper navigation, independent explorer tab
- Soft delete/restore via `is_deleted`; the current API does not store a deletion-reason field
- Auto-assign shift from user profile (name + title)
- Fallback text summary when LLM generation >30s (prevents 504)

### Settings — Internal Assets
- Asset CSV import endpoints for hardware/software assets
- Site types pulled from DB (`get_all_site_types()` merges DB `loc_type` values with defaults)
- Frontend fetches site types from `/regional/site-types` for role management

### Settings — CIS Scoring Configuration
- Scoring overrides (manual/hybrid/auto modes) with C/I/L override columns
- Global/Internal Risk controls live in Settings -> Application Settings and require `Action: Adjust Risk Scoring Overrides`

### Unified Brief
- Map-reduce pipeline ported from main (replaces single-pass generation)
- Mandatory OSINT correlation disclaimer in executive summary
- Temperature 0.35, improved prompt for operational translation
- Email formatting aligned with main: CIS alert level names, Cyber Security Director line
- `POST /email/broadcast-brief` endpoint

### Global Threat Brief (US Critical Infrastructure)
- Embedded in Global Risk tab below the CIS scoring panels
- Map-reduce pipeline with larger chunk size (20 items) covering ALL relevant articles
- CI-relevance filtering via 30+ sector keywords
- APT/nation-state keyword detection for dedicated section
- US vs Global article classification
- Separate sections: US CI Threat Assessment, APT & Nation-State Activity, Global Threat Landscape, Vulnerability & Exploit Intelligence, Local Weather & Perimeter Posture
- Local weather hazards (NWS, SPC, earthquakes) and perimeter crime data included via physical map-reduce
- No internal risk coverage (unlike Unified Brief)
- Same progress bar UI as Unified Brief with session persistence
- Scheduler default: daily at 02:00 Central via the persisted Application Settings job registry
- DB: `global_brief` / `global_brief_time` columns on SystemConfig
- API: `POST /dashboard/generate-global-brief`, `GET /dashboard/global-brief-generation-status`
- Email: `POST /email/broadcast-global-brief` (sends formatted HTML with red header, US CI focus)

### Internal Asset Risk Brief
- Embedded in Internal Risk tab below the scoring overrides
- Map-reduce pipeline correlating hardware/software assets against OSINT feeds and CISA KEVs
- Uses `InternalRiskSnapshot` data (hw_data/sw_data JSON blobs) as input
- Analyzes each asset against recent OSINT/CISA KEVs, correlates CVEs to exact deployed versions
- Groups by risk tier, provides patching recommendations
- Three-part structure: map (per-asset correlation), reduce (synthesis), master prompt (executive risk assessment)
- Same progress bar UI as Global/Unified Brief with session persistence (`internal_brief_gen_id` in sessionStorage)
- Scheduler default: every 3 hours via the persisted Application Settings job registry
- DB: `internal_brief` / `internal_brief_time` columns on SystemConfig
- API: `POST /dashboard/generate-internal-brief`, `GET /dashboard/internal-brief-generation-status`
- Email: `POST /email/broadcast-internal-brief` (sends formatted HTML with purple header, asset risk focus)
- Dummy assets seeded for testing: 15 hardware (Cisco, Palo Alto, Microsoft, Schneider Electric, Rockwell) + 30 software (Windows, SQL Server, Exchange, VMware, Ubuntu, RHEL, Docker, etc.)

### RCA Dispatch Tickets
- `generate_rca_ticket_text` ported from main — dynamic domains, compact alerts, district header
- Manual dispatch email format matches auto-scheduler
- Cascade indentation bug fixed

### AIOps RCA Page
- Site type filtering via `user.allowed_site_types`
- Map health colors reflect unresolved alert state: green when no unresolved issues remain, including acknowledged alerts; Down / Action Required is the initial active-alert state; Needs Dispatch is an explicit persisted workflow selection. Maintenance is a thicker blue outline/annotation and does not mask active alert colors; co-located sites use compact offsets and connector spokes without red alert pulses.
- Authorized users can manually mark a site Up, which resolves all unresolved site alerts and clears stale Needs Dispatch state; maintenance metadata remains separate.
- Window-fill fullscreen (CSS fixed positioning)
- Auto-clear investigating transition guard
- Maintenance can be cleared from the site dialog with no active incident; the clear removes stale ETR/reason data. Existing ETR expiry remains active.
- Save-site race condition fixed (sequential mutations)
- UTC date rollover maintenance wipe fixed

### RCA Tracking Display
- `status_modified_by`, `status_modified_at` on `MonitoredLocation`
- Tracking info in correlation cards, maintenance banner, site dialog, map popups

### Tiered Alert Escalation
- 1-min loop, P1-P5 SLA, business hours (M-F 0600-2000 Central)
- Dual SLA dictionaries (day shift vs after hours)
- On-call paging (NOC / ITNETWORK based on device type)
- Same-node flapping protection; a suppressed node does not consume unrelated site alerts
- Cascade detection (sibling alert priority escalation)
- Routine one-hour after-hours site cooldown leaves suppressed alerts pending; eligible P1 site tickets/pages can bypass it, with page delivery deduplicated per active node incident

### Correlation Engine
- 7-domain ontology, patient-zero tier scoring
- SLA/P1-P5 mapping, fleet outage detection (≥5 sites same provider)
- Chronic insights (60-day historical analysis)
- 7-stage RCA correlation chain

### Other Fixes
- Blank screen on login for single-page users — redirect to first allowed page
- Regional grid tooltips respect toggles, earthquake tooltip with depth/time
- Earthquake email alerts deduplicated
- Settings tabs follow explicit tab grants; management actions remain separately permissioned and legacy backup/destructive operations stay administrator-only
- Initial administrator recovery email can be bootstrapped with `DEFAULT_ADMIN_EMAIL`; startup applies it to an existing email-less admin and completes a matching pending setup request.
- DB pool exhaustion (NullPool for SQLite)
- Production nginx allows 10.0.0.0/8 + test.weasts.net
- Missing `monitored_locations` columns added via migration
- `alerted_eq_ids` column race condition fixed
