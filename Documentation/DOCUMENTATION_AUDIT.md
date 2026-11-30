# Documentation Audit — `dev-c`

**Audit date:** 2026-11-30
**Branch:** `dev-c`
**Scope:** Canonical documentation relocation, source-to-page coverage, active-runtime accuracy, historical-reference cleanup, and local Markdown/source links. This is a documentation-only change set; application runtime behavior is not modified.

## Runtime inventory

- Active backend: .NET 10 Domain, Application, Infrastructure, API, Worker, and Webhook projects; React/Vite/Nginx frontend.
- Database: SQLite schema at Alembic head `20261125_0025`; host-only preparation and migration. C# hosts require the expected head and do not migrate on startup.
- API: 214 current C# HTTP operations; five operations from the 219-operation historical Python contract were intentionally retired with classifier/feedback.
- Worker: 21 registry-managed jobs with handlers validated at startup.
- Shared schema: 45 application tables.
- Retained host-side Python source: 9 `src/core/` modules and 2 `src/models/` modules. `tools/offline-python/`, Alembic revisions, and QA/tests remain at workflow-level documentation only.

## Source-to-page coverage target

| Source area | Required coverage |
|---|---|
| `src/NocIfc.*` | One detailed page per tracked C# source file, mirroring project/subdirectory structure. |
| `web/src/` | One concise page per tracked TS/TSX/JS/JSX/CSS source file. |
| `src/core/`, `src/models/` | One source-linked page per retained host-support module under `src/host-python/`. |
| QA/tests, CLI scripts, individual migration revisions | Excluded from per-file pages by owner direction; test policy and operational workflow guides remain. |

The source ownership and adjacent-page rules are in [C# source reference](src/README.md), [host-side Python references](src/host-python/), [frontend references](web/README.md), and [Code Reference](CODE_REFERENCE.md).

## Documentation structure and cleanup

- Canonical current runtime documentation is `Documentation/`; root and agent-reference links use this path.
- `Documentation/src/NocIfc.*` mirrors the six C# projects. `Documentation/src/host-python/` is limited to retained support modules. `Documentation/web/src/` mirrors the React frontend.
- Retired Python API, service, worker, utility, and scheduler module references were removed from the current source-reference tree. Host migration/backup behavior is documented separately from runtime behavior.
- Dated `main` branch engineering plans/logs are under `Documentation/history/main/` and explicitly marked historical.
- User-provided untracked integration-plan/audit notes remain unchanged in the `Documentation/` root and are not treated as runtime specifications.

## Source accuracy and safety boundaries

Pages record behavior at its enforcement boundary rather than copying source line-by-line. Particular attention is given to transaction boundaries, site/page/tab/action permissions, secret-safe DTOs, HMAC/body bounds, process-local versus durable state, restore drain/rollback, CAP freshness/expiry, Central-time recurrence, BCC envelope/snapshot behavior, and last-good provider data.

External feeds, LLM responses, SMTP delivery, and runtime credentials are environment-dependent. References describe configured code behavior and failure handling, not current provider availability. No live integrations are called by this documentation pass.

## Verification record

**Completed:** 2026-11-30. Coverage was compared against Git-tracked source paths; relative Markdown targets and heading fragments were checked for current documentation and the archived `main` branch records.

| Check | Result |
|---|---|
| C# per-file coverage | Passed: all 330 tracked `.cs` files across the six `src/NocIfc.*` projects have a matching page under `Documentation/src/`. |
| Frontend per-file coverage | Passed: all 44 tracked TS/TSX/JS/JSX/CSS files under `web/src/` have a matching page under `Documentation/web/src/`. |
| Retained Python module coverage | Passed: all 11 tracked modules under `src/core/` and `src/models/` have a page under `Documentation/src/host-python/`. |
| API/scheduler/schema inventory | Current guides describe 214 C# HTTP operations, all 21 scheduler jobs, and all 45 shared SQLite tables. |
| Local Markdown paths | Passed for `Documentation/`, `README.md`, `README_DEV_C.md`, `AGENTS.md`, and `CHANGELOG.md`, including archived main records. Preserved untracked working notes were excluded from link rewriting/validation by owner direction. |
| Local Markdown heading links | Passed for the same tracked documentation/index files and archived main records. |
| Whitespace | Passed: `git diff --check`. |
| Runtime/build tests | Not rerun: this change only modifies documentation. The preceding runtime commit `fad0e93` passed 294 .NET tests and Docker builds before this pass. |

The legacy Python API/service/worker per-file corpus was removed from the current source reference tree. Historical migration/backup behavior remains in workflow-level guides; archived `main`-branch plans are isolated under `history/main/`. No application code or QA/test/script files were changed.
