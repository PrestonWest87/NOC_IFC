# Documentation Audit — `dev`

**Audit date:** 2026-12-31

**Branch:** `dev`

**Scope:** Root project guidance, the documentation tree, source-mirrored references, and the links between them. Executable code and tracked configuration remain the authority for current behavior.

## Current system baseline

- The active backend uses .NET 10 and eight C# projects: Domain, Application, Infrastructure, API, Worker, Webhook, Fiber Gateway, and Migrator. The client is React/Vite.
- `dev` uses an isolated Compose project and `./data-dev`. `main` retains a separate production Compose project and `./data` storage. See [Deployment](../operations/DEPLOYMENT.md); do not infer production state from local files.
- EF Core migrations own the C# database schema. The one-shot Migrator service creates, adopts, or upgrades the database and seeds defaults before the API, Worker, and Webhook start.
- The Worker registry defines 22 scheduled jobs. Startup validation checks that every registered job has a handler.
- Permission IDs come from `contracts/permission_catalog.json`. The API enforces page, tab, action, and site-type access. `system.admin` is a permission, not a role name.
- The Fiber Gateway is the only process that queries the ArcGIS fiber SQL Server. The API calls it over the configured gateway connection.
- The current API schema is generated from registered MVC controllers. The Python/FastAPI implementation is historical and is not the active `dev` runtime.

## Documentation structure

The documentation remains in repository Markdown; no separate publishing platform has been selected. Main guides are organized by role and task under `guides/`, `administration/`, `operations/`, `reference/`, `architecture/`, `engineering/`, and `publishing/`. Build and deployment configuration is documented under `config/`.

`Documentation/src/` mirrors the C# source tree. Handwritten C# files have per-file references. Generated Entity Framework entities and migrations have folder indexes. `Documentation/web/src/` mirrors frontend source; feature routes and designated shared folders own the references for their grouped files. The [Code Reference](CODE_REFERENCE.md) defines these rules.

## Changes in this overhaul

- Reorganized the top-level reference pages into audience- and task-based folders and updated relative links across the documentation set.
- Reworked the root README and documentation landing page. Added folder indexes, a user guide, a workspace behavior reference, a glossary, and the ISO 24495-1:2023-aligned [Documentation Standard](DOCUMENTATION_STANDARD.md).
- Reviewed the root contributor guidance and refreshed `README_DEV_C.md` to separate the current runtime note from historical conversion checkpoints.
- Corrected outdated runtime, project, scheduler, route, template, and branch-workflow claims against current source and repository configuration.
- Completed source-page coverage for the current C# and frontend trees. Added missing references for Microsoft sign-in, topology diagnostics, log sanitization, page help, interactive tooltips, and related helpers. Listed grouped frontend files on their owning pages.
- Added `scripts/check-documentation.mjs` to check local Markdown links, GitHub-style heading anchors, and the documented source-coverage rules.
- Rewrote the Git Operations guide around the `dev`/`main` separation, explicit review, and non-destructive recovery. Updated current project pointers after moving the guides.

## Verification record

| Check | Result |
|---|---|
| Documentation checker | Passed. See exact counts below. The checker validates local inline links and heading fragments; it does not fetch external URLs. |
| C# source references | Passed: 493/493 non-generated files have direct pages; 157 generated files use the two generated-folder references. |
| Frontend source references | Passed: 189/189 files have direct or named owner-page entries; 121 entries are covered by owner pages. |
| Whitespace | Passed: `git diff --check` and a trailing-whitespace scan across 683 Markdown files. |
| .NET tests and frontend build | Not run. This change updates documentation and the documentation checker, not application code. |
| Live integrations and production data | Not accessed. No production database, external provider, or production host was used. |

The checker scanned 683 Markdown files and resolved 1,404 local link targets and 71 heading fragments.

Earlier audit snapshots and test totals were removed from this page so they cannot be mistaken for the current verification record. Use Git history for those dated records.
