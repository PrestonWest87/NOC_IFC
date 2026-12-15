# Documentation Audit — v3.0.0 Source

**Audit date:** 2026-12-15
**Source branch:** `dev` (the audited source tree was promoted to `main` for v3.0.0)
**Scope:** Every guide and per-file reference under `Documentation/`, checked against the current source as the source of truth: inventories, per-file behavior, coverage, duplicate topics, and links. The coverage rules this audit applies are in [Code Reference](CODE_REFERENCE.md).

## Runtime inventory (verified against source)

| Item | Count | Verified against |
|---|---|---|
| HTTP operations | 252 controller operations (250 under `/api/v1`, plus `/health` and `/ready`); `/ws` is a minimal-API route | Controller `[Route]`/`[Http*]` attributes, per class; every operation is described in [API](API.md) |
| Scheduler jobs | 22 | `SchedulerSettingsCommands` registry and `ScheduledJobExecutor`; [Scheduler](SCHEDULER.md) matches |
| SQLite tables | 50 | `NocIfcDbContextModelSnapshot` and `NocIfcDbContext` DbSets; [Database Schema](DATABASE_SCHEMA.md) matches |
| Permission keys | 60 | `contracts/permission_catalog.json`; [Permissions](PERMISSIONS.md) matches, and `DatabaseSeeder` built-in roles match the documented defaults |
| C# source files | 361 hand-written, each with its own page; 87 entity and generated migration files covered by two folder pages | `src/NocIfc.*` |
| Frontend source files | 150, each with a page, an owning route page (`pages/<feature>/`), or a folder README | `web/src/` |

## Changes made in this audit

### Consolidated or removed

| Removed | Reason | Where the content lives now |
|---|---|---|
| `IN_CODE_DOCUMENTATION_PLAN.md` | Duplicated the documentation standard and had drifted from it. | Merged into [Code Reference](CODE_REFERENCE.md) (coverage rules, writing rules, review checklist). |
| `history/main/` (README, efficiency/migration plan and log) | Python-era `main` records describing removed code; they were not current guidance. | Git history: `git show ccb1635:Documentation/history/main/IMPLEMENTATION_LOG_EFFICIENCY_AND_MIGRATIONS.md` (linked from `AGENTS.md`). |
| Environment-variable tables in [Deployment](DEPLOYMENT.md), [Getting Started](GETTING_STARTED.md), and [Operations Reference](OPERATIONS_REFERENCE.md) | Three copies had drifted (missing `SMTP_TLS_VALIDATION`, `NWS_API_USER_AGENT`, backup variables). | One table in [config/env_example.md](config/env_example.md) with a Required column; the guides link to it. |

`src/README.md` and `web/README.md` were reduced to short indexes that point at Code Reference.

### Corrected to match the code

- **Inventories:** API operation counts (214 → 252) in API and Architecture; `compile-map` first element described as `layers`; scheduler pages gain `dashboard_metric_history`; entity folder page 49 → 50 tables.
- **Stale runtime claims:** Database Schema's Python-era SQLite tuning section (`init_db`, NullPool, pragmas) replaced with the C# behavior (migrator WAL, `Pooling=false`, backup `busy_timeout`, `PRAGMA optimize` in database maintenance); Permissions no longer cites removed Python modules; Git Operations records the current main/dev/archive/tag states; deployment guidance matches main's v2.0.0-final data path and ports. `compose.dev-c.yaml`, `README_DEV_C.md`, and `CHANGELOG.md` retain their historical names and context where relevant.
- **Per-file pages whose source changed after the page (89 updated):** the full list is in the change set. Notable behavior now recorded: audit-log category/user filters (invalid values → 422); favorites and 24-hour clock on login/profile; cloud planned-maintenance windows and their exclusion from briefs, Daily Fusion, rolling summary, RCA root causes, and dashboard counts; whole-word keyword scoring with simple suffixes; feed text converted to plain text (RSS, CISA KEV, CAD); manual AIOps tickets always go to the Remedyforce address; facilities site insert/remove and home-base reset; backup active marker and staged-preparation fields; backup-upload binding diagnostics; SAP status feed URL rules; asset CSV export; RSS CSV upsert; inline field errors on Resource Allocation forms; WebSocket reconnect on grant change and bounded alert-ID memory; Markdown preview helpers and browser CSV parsing; email-off button rules.
- **Shared map warnings (`78c40a4`, rebased onto):** the new `GET /maps/high-alert-weather-warnings` is in the counts and in Permissions; `RegionalMapQueries`, `ConusMap`, and the Regional Grid page now record its shared compile cache, single shared query, layer order, and that page switches do not hide it.
- **Corrected claims:** the CAD certificate pin does not retire itself after the provider renews (see Known issues); clearing a facility coordinate does not clear it on the server; `App.tsx` error handling is `ErrorBoundary` with `PageErrorPage`/`AppCrashScreen`, not `PageErrorBoundary`.

### Added

- C# pages: [`SystemStatusController`](src/NocIfc.Api/Controllers/SystemStatusController.md), [`FavoriteView`](src/NocIfc.Domain/Identity/FavoriteView.md), [`CrimeDataCertificatePolicy`](src/NocIfc.Infrastructure/Integrations/Threat/CrimeDataCertificatePolicy.md).
- Frontend pages: [`AiOffState`](web/src/components/AiOffState.md), [`SystemMarquee`](web/src/components/SystemMarquee.md), [widgets folder](web/src/components/widgets/README.md), hooks [`useSystemStatus`](web/src/hooks/useSystemStatus.md), [`useRestoreNotice`](web/src/hooks/useRestoreNotice.md), [`useTabParam`](web/src/hooks/useTabParam.md), utils [`favorites`](web/src/utils/favorites.md), [`theme`](web/src/utils/theme.md), [`toast`](web/src/utils/toast.md), [`cx`](web/src/utils/cx.md), [`score`](web/src/utils/score.md), and [`UiKitPage`](web/src/pages/UiKitPage.md). `restoreId.ts`, `resources/RecordDialogs.tsx`, and `threat-telemetry/types.ts` are now named on their owning pages.
- Hand-maintained EF mapping decisions in [`NocIfcDbContext`](src/NocIfc.Infrastructure/Persistence/EntityFramework/NocIfcDbContext.md) and the accepted legacy schema shapes in [`SchemaSnapshot`](src/NocIfc.Infrastructure/Persistence/EntityFramework/SchemaSnapshot.md).

## Verification record

| Check | Result |
|---|---|
| C# per-file coverage | Passed: 361/361 hand-written files have a page; entity and migration folder pages list every file. No orphan pages. |
| Frontend coverage | Passed: every `web/src/` file has a page, an owning route page that names it, or a folder README entry. No orphan pages. |
| Inventories | API 252 operations, 22 jobs, 50 tables, 60 permission keys, as above. |
| Local Markdown paths and heading anchors | Passed (0 broken) for `Documentation/`, `README.md`, `README_DEV_C.md`, and `AGENTS.md`. |
| Whitespace | Passed: `git diff --check`. |
| Runtime/build tests | Not run: this audit changed documentation only. |

External feeds, LLM responses, SMTP delivery, and credentials are environment-dependent; pages describe configured code behavior and failure handling, not provider availability. No live integrations were called.

## Known issues found (not fixed here)

- **CAD certificate pin:** `CrimeDataCertificatePolicy` is meant to stop accepting the pinned expired certificate once the provider presents a valid one, but that path is unreachable (a valid certificate returns before the disarm, and `IHttpClientFactory` recycles handlers). Remove the pin by hand after the provider renews.
- **Facility coordinates:** the Facilities editor sends a cleared coordinate as empty, but the store keeps the stored value for empty or zero, so a coordinate cannot be cleared from the UI.
