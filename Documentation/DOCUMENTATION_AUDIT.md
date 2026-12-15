# Documentation Audit — `dev`

**Audit date:** 2026-12-15
**Branch:** `002-fiber-incident-console` (based on `dev`)
**Scope:** Source-to-page coverage, active-runtime accuracy, and local Markdown/source links. Updated for the Fiber Incident Console source, migrations, UI, permissions, and fail-closed GIS gate.

## Runtime inventory

- Active backend: .NET 10 Domain, Application, Infrastructure, API, Worker, Webhook, and Migrator projects; React/Vite/Nginx frontend.
- Database: SQLite schema owned by EF Core migrations (baseline reproduces Alembic `20261125_0025`; Alembic databases are adopted). The one-shot `migrate` service applies migrations and seeds; the other hosts require the latest migration and never migrate.
- API: the OpenAPI schema is generated from current MVC controllers; the Fiber Incident Console routes are listed in [API](API.md).
- Worker: 22 registry-managed jobs with handlers validated at startup.
- Shared schema: 62 application tables.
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
| C# per-file coverage | Passed for the feature delta: all 382 hand-written `.cs` files across the seven `src/NocIfc.*` projects have matching pages under `Documentation/src/`; 76 scaffolded entity/generated migration files are covered by their folder pages. |
| Frontend per-file coverage | Passed for the feature delta: all 54 tracked TS/TSX/JS/JSX/CSS files under `web/src/` have matching pages under `Documentation/web/src/`. |
| API/scheduler/schema inventory | Current API routes are described in [API](API.md), including the feature-scoped incident routes; all 22 Worker jobs and 62 shared SQLite tables are documented. |
| Local Markdown paths/headings | The base audit passed these checks on 2026-12-01. A full repository-wide link/heading recheck was not run after the feature documentation delta. |
| Whitespace | Passed: `git diff --check`. |
| Runtime/build tests | Passed: 524 .NET tests (414 application, 110 API), including fresh/adopted SQLite schema checks; `web/npm run build` passed. Full `web/npm run lint` still reports existing diagnostics in `SystemMarquee.tsx`, `BriefPanel.tsx`, and `MapContainer.tsx`; changed Fiber Incident files pass targeted Oxlint. |

Live GIS transport/browser scenarios were not exercised. The registered provider intentionally makes no outbound request until the GIS owner confirms authentication, approved DNS/destinations, and authoritative route topology.

The Python per-file corpus was removed from the source reference tree. The retired Alembic revision history is summarized in [Migration Compatibility](MIGRATION_COMPATIBILITY.md); archived `main`-branch plans are isolated under `history/main/`.
