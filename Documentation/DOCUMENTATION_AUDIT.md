# Documentation Audit — `dev`

**Audit date:** 2026-12-01
**Branch:** `dev`
**Scope:** Source-to-page coverage, active-runtime accuracy, and local Markdown/source links. Updated for the EF Core merge into `dev`, isolated dev Compose settings, and removal of Python from the repository.

## Runtime inventory

- Active backend: .NET 10 Domain, Application, Infrastructure, API, Worker, Webhook, and Migrator projects; React/Vite/Nginx frontend.
- Database: SQLite schema owned by EF Core migrations (baseline reproduces Alembic `20261125_0025`; Alembic databases are adopted). The one-shot `migrate` service applies migrations and seeds; the other hosts require the latest migration and never migrate.
- API: 214 current C# HTTP operations; five operations from the 219-operation historical Python contract were intentionally retired with classifier/feedback.
- Worker: 22 registry-managed jobs with handlers validated at startup.
- Shared schema: 47 application tables.
- Python: none. The former `src/core/`, `src/models/`, `migrations/`, `tools/offline-python/`, and `alembic.ini` were removed.

## Source-to-page coverage target

| Source area | Required coverage |
|---|---|
| `src/NocIfc.*` | One detailed page per tracked C# source file, mirroring project/subdirectory structure. |
| `web/src/` | One concise page per tracked TS/TSX/JS/JSX/CSS source file. |
| `Persistence/EntityFramework/Entities/`, `.../Migrations/` | Scaffolded/generated files: one folder page each. |
| QA/tests | Excluded from per-file pages by owner direction; test policy and operational workflow guides remain. |

The source ownership and adjacent-page rules are in [C# source reference](src/README.md), [frontend references](web/README.md), and [Code Reference](CODE_REFERENCE.md).

## Documentation structure and cleanup

- Canonical current runtime documentation is `Documentation/`; root and agent-reference links use this path.
- `Documentation/src/NocIfc.*` mirrors the seven C# projects. `Documentation/web/src/` mirrors the React frontend.
- Retired Python module references, including the former host-side migration/backup modules, were removed from the source-reference tree.
- Dated `main` branch engineering plans/logs are under `Documentation/history/main/` and explicitly marked historical.
- User-provided untracked integration-plan/audit notes remain unchanged in the `Documentation/` root and are not treated as runtime specifications.

## Source accuracy and safety boundaries

Pages record behavior at its enforcement boundary rather than copying source line-by-line. Particular attention is given to transaction boundaries, site/page/tab/action permissions, secret-safe DTOs, HMAC/body bounds, process-local versus durable state, restore drain/rollback, CAP freshness/expiry, Central-time recurrence, BCC envelope/snapshot behavior, and last-good provider data.

External feeds, LLM responses, SMTP delivery, and runtime credentials are environment-dependent. References describe configured code behavior and failure handling, not current provider availability. No live integrations are called by this documentation pass.

## Verification record

**Completed:** 2026-12-01 (EF Core cut-over). Coverage was compared against Git-tracked source paths; relative Markdown targets and heading fragments were checked for current documentation and the archived `main` branch records.

| Check | Result |
|---|---|
| C# per-file coverage | 361 of 364 hand-written `.cs` files across the seven `src/NocIfc.*` projects have a matching page under `Documentation/src/` (re-checked 2026-12-10 for the RBAC rewrite, which added pages for `EffectiveAccess`, `RbacLegacyPermissionMap`, `SqliteRoleAssignments`, `LastAdministratorException`, and `LastAdministratorExceptionFilter`). Pre-existing gaps: `SystemStatusController`, `CrimeDataCertificatePolicy`, `FavoriteView`. The 90 entity and generated migration files are covered by their folder pages. No orphan pages. |
| Frontend per-file coverage | Passed: tracked TS/TSX/JS/JSX/CSS files under `web/src/` have a matching page or folder-page section under `Documentation/web/src/` (`RoleWizard.tsx` and `RoleGrants.tsx` added 2026-12-10 to the `pages/admin/` folder page). |
| API/scheduler/schema inventory | Current guides describe 214 C# HTTP operations, all 21 scheduler jobs, and all 47 shared SQLite tables. |
| Local Markdown paths | Passed for `Documentation/`, `README.md`, `README_DEV_C.md`, `AGENTS.md`, and `CHANGELOG.md`, including archived main records. Preserved untracked working notes were excluded from link rewriting/validation by owner direction. |
| Local Markdown heading links | Passed for the same tracked documentation/index files and archived main records. |
| Whitespace | Passed: `git diff --check`. |
| Runtime/build tests | Passed with the EF cut-over: 307 .NET tests (250 application, 57 API), the backend Docker build, and the Compose stack adopting an Alembic `20261125_0025` database. |

The Python per-file corpus was removed from the source reference tree. The retired Alembic revision history is summarized in [Migration Compatibility](MIGRATION_COMPATIBILITY.md); archived `main`-branch plans are isolated under `history/main/`.
