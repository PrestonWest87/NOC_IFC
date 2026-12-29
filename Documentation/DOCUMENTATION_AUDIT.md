# Documentation Audit — `dev`

**Audit date:** 2026-12-15
**Branch:** `dev` (CIS/contextual RSS, RBAC, and Fiber Incident Console integrated)
**Scope:** Every guide and per-file reference under `Documentation/`, checked against current source for behavior, coverage, duplicate topics, and links. Coverage rules are in [Code Reference](CODE_REFERENCE.md).

## Runtime inventory (verified against source)

- Active backend: .NET 10 Domain, Application, Infrastructure, API, Worker, Webhook, and Migrator projects; React/Vite/Nginx frontend.
- Database: SQLite schema owned by EF Core migrations (baseline reproduces Alembic `20261125_0025`; Alembic databases are adopted). The one-shot `migrate` service applies migrations and seeds; the other hosts require the latest migration and never migrate.
- API: the OpenAPI schema is generated from current MVC controllers; CIS/RBAC, crime-feed, and Fiber Incident Console routes are listed in [API](API.md).
- Worker: 23 registry-managed jobs with handlers validated at startup.
- Permissions: stable permission IDs and labels are sourced from `contracts/permission_catalog.json`; Fiber Incident grants remain explicit and are not seeded to analyst/custom roles.
- Shared schema: full application table inventory is documented in [Database Schema](DATABASE_SCHEMA.md).
- Python: none. The former `src/core/`, `src/models/`, `migrations/`, `tools/offline-python/`, and `alembic.ini` were removed.

## Changes made in this audit

### Consolidated or removed

| Removed | Reason | Where the content lives now |
|---|---|---|
| `IN_CODE_DOCUMENTATION_PLAN.md` | Duplicated the documentation standard and had drifted from it. | Merged into [Code Reference](CODE_REFERENCE.md) (coverage rules, writing rules, review checklist). |
| `history/main/` (README, efficiency/migration plan and log) | Python-era `main` records describing removed code; they were not current guidance. | Git history: `git show ccb1635:Documentation/history/main/IMPLEMENTATION_LOG_EFFICIENCY_AND_MIGRATIONS.md` (linked from `AGENTS.md`). |
| Environment-variable tables in [Deployment](DEPLOYMENT.md), [Getting Started](GETTING_STARTED.md), and [Operations Reference](OPERATIONS_REFERENCE.md) | Three copies had drifted (missing `SMTP_TLS_VALIDATION`, `NWS_API_USER_AGENT`, backup variables). | One table in [config/env_example.md](config/env_example.md) with a Required column; the guides link to it. |

`src/README.md` and `web/README.md` were reduced to short indexes that point at Code Reference.

### Corrected to match the code

- **Inventories:** the API and Architecture guides now point to the active OpenAPI contract; the 22-job Worker registry and complete EF/SQLite schema are documented without carrying forward pre-merge table/operation counts.
- **Stale runtime claims:** Database Schema's Python-era SQLite tuning section (`init_db`, NullPool, pragmas) replaced with the C# behavior (migrator WAL, `Pooling=false`, backup `busy_timeout`, `PRAGMA optimize` in database maintenance); Permissions no longer cites removed Python modules; Git Operations names `dev` instead of the absent `architecture/monolith-to-decoupled`; references to the retired `dev-c` branch and its Compose project were removed from current guidance (`compose.dev-c.yaml` keeps its file name, and `README_DEV_C.md` and `CHANGELOG.md` keep their dated history).
- **Per-file pages updated for the combined source:** audit-log filters; login roles, permission IDs, favorites, and clock preference; CIS assessment completeness and scoring; planned cloud maintenance exclusions; whole-word scoring and feed freshness; sanitized CAD diagnostics; Fiber Incident routes, storage, permissions, and UI; and shared-map warning behavior.
- **Shared map warnings (`78c40a4`, rebased onto):** `GET /maps/high-alert-weather-warnings` is documented in API and Permissions; `RegionalMapQueries`, `ConusMap`, and the Regional Grid page record its shared compile cache, single shared query, layer order, and that page switches do not hide it.
- **Corrected claims:** clearing a facility coordinate does not clear it on the server; `App.tsx` error handling is `ErrorBoundary` with `PageErrorPage`/`AppCrashScreen`, not `PageErrorBoundary`.

### Added

- C# pages: [`SystemStatusController`](src/NocIfc.Api/Controllers/SystemStatusController.md), [`FavoriteView`](src/NocIfc.Domain/Identity/FavoriteView.md), [`CrimeDataCertificatePolicy`](src/NocIfc.Infrastructure/Integrations/Threat/CrimeDataCertificatePolicy.md), and the RBAC, CIS/source-freshness, and Fiber Incident feature areas.
- Frontend pages: [`AiOffState`](web/src/components/AiOffState.md), [`SystemMarquee`](web/src/components/SystemMarquee.md), [widgets folder](web/src/components/widgets/README.md), hooks [`useSystemStatus`](web/src/hooks/useSystemStatus.md), [`useRestoreNotice`](web/src/hooks/useRestoreNotice.md), [`useTabParam`](web/src/hooks/useTabParam.md), utils [`favorites`](web/src/utils/favorites.md), [`theme`](web/src/utils/theme.md), [`toast`](web/src/utils/toast.md), [`cx`](web/src/utils/cx.md), [`score`](web/src/utils/score.md), and [`UiKitPage`](web/src/pages/UiKitPage.md). `restoreId.ts`, `resources/RecordDialogs.tsx`, and `threat-telemetry/types.ts` are now named on their owning pages.
- Hand-maintained EF mapping decisions in [`NocIfcDbContext`](src/NocIfc.Infrastructure/Persistence/EntityFramework/NocIfcDbContext.md) and the accepted legacy schema shapes in [`SchemaSnapshot`](src/NocIfc.Infrastructure/Persistence/EntityFramework/SchemaSnapshot.md).

## Verification record

| Check | Result |
|---|---|
| C# per-file coverage | RBAC, CIS/source-scoring, and Fiber Incident references are mapped; exact post-merge source/page totals were not recalculated. |
| Frontend coverage | Route and component references include the new incident console and RBAC UI; exact post-merge totals were not recalculated. |
| API/scheduler/schema inventory | [API](API.md), [Scheduler](SCHEDULER.md), and [Database Schema](DATABASE_SCHEMA.md) describe the merged routes, 23 jobs, and schema. |
| Local Markdown paths/headings | Passed: checked 577 tracked Markdown files; no missing local targets or heading anchors. |
| Whitespace | Passed: `git diff --cached --check`. |
| Runtime/build tests | Passed: 702 .NET tests (550 application, 152 API); frontend production build passed under Node 22. `npm run lint` still reports existing React lint errors outside the SQL database panel. |

Live SQL Server/route-provider browser scenarios were not exercised. Metadata and connection tests use fakes; the runtime ICM provider intentionally makes no database request until the configured geometry and topology mappings are verified in the intended environment.

External feeds, LLM responses, SMTP delivery, and credentials are environment-dependent; pages describe configured code behavior and failure handling, not provider availability. No live integrations were called.

## Known issues found (not fixed here)
- **Facility coordinates:** the Facilities editor sends a cleared coordinate as empty, but the store keeps the stored value for empty or zero, so a coordinate cannot be cleared from the UI.

## Follow-up — Counted Fiber Incident staffing (2026-12-18)

Updated the operator/API/schema and per-file references for separate company/type configuration and counted incident groups. The docs describe immutable group snapshots, server-timestamped milestones, terminal `RELEASED` behavior, and refreshed Affected spans after adding damage. Removed references to the retired individual-crew UI; legacy identity/assignment tables are documented as migration-retained and unused by current application paths.

| Check | Result |
|---|---|
| .NET tests | 763 passed: 605 application and 158 API tests. Restore/build emitted NU1903 for `Microsoft.Bcl.Cryptography` 10.0.15 (GHSA-jhxf-6qff-p2jg). |
| Markdown links | 1,139 local link targets across 565 Documentation/spec Markdown files; all exist. |
| Frontend | Production build passed in the Node 22 `web/Dockerfile` builder. Vite reports the existing >500 kB chunk-size warning. |
| Whitespace | `git diff --check` passed. |

Browser-based and two-client quickstart scenarios were not run.

## Follow-up — LLM Pipeline Modernization (2026-12-28)

Added model-aware offline tokenization and input budgeting, deterministic intelligence preprocessing and batch planning, untrusted-evidence boundaries across LLM workflows, fail-closed structured KEV audit validation, and a bounded SQLite completion cache. Updated the cross-cutting guide, workflow/schema/migration/operations references, and per-file source pages.

| Check | Result |
|---|---|
| .NET tests | 890 passed: 723 application and 167 API tests, including the fresh/upgrade migration and cache tests. |
| NuGet restore | Succeeded without the earlier `NU1903` warning after the Fiber Gateway explicitly references the centrally pinned `Microsoft.Bcl.Cryptography` version. |
| Markdown links | 1,202 local Documentation targets checked; all exist. |
| Source references | All 43 changed C# source files have a matching per-file or migration-folder reference. |
| Frontend | A clean Node 22 Dockerfile builder passed; Vite reported the existing >500 kB chunk warning. The clean install reported five high-severity npm audit findings, which were not investigated or changed here. The host `npm run build` cannot use the installed Node 18 runtime (`node:util.styleText` is unavailable there). |
| Whitespace | `git diff --check` passed; added untracked files were also checked for trailing whitespace. |

No live LLM providers or production databases were used. Browser-based workflows were not run.
