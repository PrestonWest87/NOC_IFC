# Documentation Audit — `dev-cis`

**Audit date:** 2026-12-15
**Branch:** `dev-cis` (CIS + RBAC + Fiber Incident Console)
**Scope:** Source-to-page coverage, active-runtime accuracy, and local Markdown/source links across the merged CIS, RBAC, and ICM implementation.

## Runtime inventory

- Active backend: .NET 10 Domain, Application, Infrastructure, API, Worker, Webhook, and Migrator projects; React/Vite/Nginx frontend.
- Database: SQLite schema owned by EF Core migrations (baseline reproduces Alembic `20261125_0025`; Alembic databases are adopted). The one-shot `migrate` service applies migrations and seeds; the other hosts require the latest migration and never migrate.
- API: the OpenAPI schema is generated from current MVC controllers; the Fiber Incident Console routes are listed in [API](API.md).
- Worker: 22 registry-managed jobs with handlers validated at startup.
- Shared schema: full application table inventory is documented in [Database Schema](DATABASE_SCHEMA.md).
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

**Base audit completed:** 2026-12-01 (EF Core cut-over). **Feature delta reviewed:** 2026-12-15. The base audit compared coverage against Git-tracked source paths and checked relative Markdown targets/heading fragments for current documentation and archived `main` records.

| Check | Result |
|---|---|
| C# per-file coverage | RBAC source pages and the ICM feature's per-file pages are present. Exact tracked-file/page totals were not recalculated during this merge. |
| Frontend per-file coverage | RBAC editor references and ICM page/component references are present. Exact tracked-file/page totals were not recalculated during this merge. |
| API/scheduler/schema inventory | [API](API.md), [Scheduler](SCHEDULER.md), and [Database Schema](DATABASE_SCHEMA.md) cover the merged endpoints, 22 Worker jobs, and SQLite tables. |
| Local Markdown paths/headings | Passed: checked 608 tracked Markdown files; no missing local targets or heading anchors. |
| Whitespace | Passed: `git diff --check`. |
| Runtime/build tests | Passed: 678 .NET tests (527 application, 151 API); frontend production build passed under Node 22. |

Live GIS transport/browser scenarios were not exercised. The registered provider intentionally makes no outbound request until the GIS owner confirms authentication, approved DNS/destinations, and authoritative route topology.

The Python per-file corpus was removed from the source reference tree. The retired Alembic revision history is summarized in [Migration Compatibility](MIGRATION_COMPATIBILITY.md); archived `main`-branch plans are isolated under `history/main/`.
