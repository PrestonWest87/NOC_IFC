# NOC Intelligence Fusion Center — Spec Kit Project Context

**Context snapshot:** 2026-12-30. The current worktree is `dev`; `main` also runs the .NET 10/C#
runtime. Verify the checked-out branch and source before applying branch-specific details.

## Product purpose

The NOC Intelligence Fusion Center (IFC) is an operations and intelligence workspace for
Network Operations Centers. It brings cyber threat intelligence, infrastructure and SolarWinds
alerts, weather and regional hazards, physical security incidents, network telemetry,
vulnerabilities, and internal asset risk into one operating picture. Operators correlate
events, investigate and dispatch incidents, manage shifts, and produce briefings and
operational messages.

## Historical background

- The original application used a Python/FastAPI API, scheduler, and SolarWinds webhook with a
  React frontend and SQLite. It covered RSS/OSINT, weather, crime, AIOps correlation, risk
  scoring, reporting, operational email, and backup/restore.
- `architecture/monolith-to-decoupled` retains the separate FastAPI + React SPA architecture.
- The C# backend conversion was developed on a separate branch, merged into `dev` on 2026-12-01,
  and promoted to `main` for v3.0.0 on 2026-12-15. The active C# runtime retains the React/Vite frontend and uses a
  modular monolith split across API, Worker, Webhook, and Migrator hosts.
- EF Core is the schema authority for the C# runtime. The migrator can adopt a compatible
  Python-era SQLite database at Alembic revision `20261125_0025`; the hand-checked baseline
  migration and normalized adoption schema are immutable. The legacy Python runtime and
  migration tooling are not active on `main`.
- The local article-classifier and Keep/Dismiss feedback feature were retired on the C#
  branches. Historical feedback values are inert; deterministic keyword scoring remains.

## Current runtime and branch boundaries

The active runtime on `main` and `dev` is .NET 10/C# with a React/Vite web client and SQLite.
The backend follows Domain → Application → Infrastructure dependency direction; API, Worker,
Webhook, and Migrator are host/composition roots. The API exposes REST and authenticated
WebSocket operations, the Worker runs 23 registry-managed jobs, and the Webhook receives
SolarWinds alerts.

| Branch | Runtime at snapshot | Compose project and database |
|---|---|---|
| `main` | C# hosts + React/Vite | `noc_ifc`, `./data` (v2-compatible ports 8101/8100/8501/5173) |
| `dev` | C# hosts + React/Vite | `noc-ifc-dev`, `./data-dev` (isolated ports 8102/8099/8503/5174) |
| `architecture/monolith-to-decoupled` | Historical FastAPI + React SPA | Separate branch/runtime; verify its own guidance |

Keep branch-specific Compose projects and SQLite directories isolated. `main` uses the v2.0.0-final
data path and published ports for C# compatibility; `dev` retains its separate development mapping.
Inspect the checked-out branch instructions before starting services.

## Current project status

- Current worktree branch at the snapshot is `dev`. The source-aligned C# documentation under
  `Documentation/` describes the active runtime; `README_DEV_C.md` records the conversion.
- The Email Simplification plan for GitHub issue #3 originated on `dev` and was promoted to
  `main` for v3.0.0. Phase 6 remains blocked pending a read-only production check of
  `operational_emails.fields_json`; local databases contain no linked Operational Email history.
  Do not infer the production data shape or perform this migration from local data.
- Phase 8 moved linked follow-up fields onto template definitions. Merging the source-list
  endpoints and extracting the composer follow-up hook were explicitly deferred; they require
  a justified need and browser verification before being reconsidered.
- `AGENTS.md` records current operating rules and open work, not implementation history. Do not
  treat historical test/build results as proof that new work in the current worktree has passed.
- Completed implementation history is recorded in `README_DEV_C.md` and canonical documentation;
  current source remains the authority for runtime behavior.

## Project constraints and working policies

- `qa/NocIfc.Application.Tests/` and `qa/NocIfc.Api.Tests/` are the tracked C# xUnit test
  projects. Run `dotnet test NocIfc.sln` for relevant backend changes. The separate legacy
  `tests/` directory is local-only by user request; do not stage or re-add it unless asked.
- Run `npm run build` from `web/` for frontend changes. For schema or deployment work, use
  disposable database copies and the relevant migration, Compose, health, and readiness checks.
- Before migrations, restore, release, or destructive administrative work, create and verify a
  backup. Keep `.env`, encryption keys, production data, and plaintext database exports out of
  version control.
- Preserve unrelated worktree changes. Keep `dev` and historical branch work
  separate; do not merge, synchronize, commit, or push between branches unless the user asks.
- `Documentation/` is the canonical current C# reference root. Update affected API, schema,
  permissions, scheduler, deployment, data-flow, UI, and source-reference documentation with
  behavior changes.

## Spec Kit usage

- This file is project background, not a feature request, feature specification, or backlog.
  The user's current feature request defines scope; `.specify/memory/constitution.md` governs;
  current source and source-aligned `Documentation/` define runtime behavior. Use `AGENTS.md`
  for current operating rules and `README_DEV_C.md` for C# conversion history. If these sources
  disagree, check the current branch's source and documentation rather than assuming old
  history is current.
- `.specify/feature.json` currently points to `specs/001-update-cis-rss-scoring`. Feature-scoped
  scripts resolve an explicit `SPECIFY_FEATURE_DIRECTORY` first, then this pointer; verify it is
  the intended feature before running `/speckit.plan`, `/speckit.tasks`, `/speckit.analyze`, or
  `/speckit.implement`. Do not change the pointer without confirming the intended target.
- `/speckit.specify` creates feature artifacts; `/speckit.analyze` requires a complete `tasks.md`.
  Never point a feature-scoped command at this project-context file as a substitute.
- Completed implementation history is context, not a backlog. Carry an item into a feature only
  when the user's request or that feature's artifacts require it.
- The constitution is currently version 1.0.0. Its original ratification date remains a
  TODO and needs maintainer confirmation.

## Canonical references

- `AGENTS.md` — current branch rules, data safety, open work, verification, and documentation
  pointers.
- `README.md` — product overview, user areas, deployment quick start, and security notes.
- `README_DEV_C.md` — C# conversion decisions and branch/runtime history.
- `Documentation/README.md` and `Documentation/ARCHITECTURE.md` — current architecture and
  documentation map.
- `Documentation/MIGRATION_COMPATIBILITY.md`, `Documentation/PERMISSIONS.md`,
  `Documentation/SCHEDULER.md`, and `Documentation/MAINTENANCE.md` — authoritative migration,
  authorization, scheduler, backup, restore, and maintenance details.
- `contracts/permission_catalog.json` and `contracts/column_defaults.json` — shared permission
  and persistence-default contracts.
