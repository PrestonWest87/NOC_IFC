# NOC Intelligence Fusion Center Constitution

## Core Principles

### I. Operational Integrity and Data Preservation
The IFC MUST protect the correctness and continuity of incident records, site data, account
state, and operational workflows. Data changes MUST follow an explicit migration or retention
policy; destructive or recovery operations MUST have a verified backup and a recovery path.
Rationale: the IFC supports live response and operational history, so maintenance MUST NOT
silently lose or corrupt state.

### II. Authorization at Every Server Boundary
Every protected HTTP route, authenticated WebSocket command, and user-scoped data operation
MUST enforce authorization on the server. Backend checks MUST validate the active session and
applicable page, tab, action, and site-type scope; frontend visibility is not an authorization
control. Permission keys MUST use the shared catalog, grants MUST follow least privilege, and
secrets MUST NOT be returned in ordinary settings reads, logs, or version control. Rationale:
operators rely on access controls to protect sensitive operational data and prevent
unauthorized actions.

### III. Bounded and Resilient Integrations
External input and asynchronous work MUST have explicit bounds for request sizes, queues,
provider timeouts and results, and scheduled concurrency. Trust boundaries MUST validate input
and configured signatures. A failing external source MUST NOT prevent unrelated ingestion or
scheduled work; source failures and freshness MUST remain distinguishable from platform health.
Rationale: the IFC depends on independently operated providers whose outages, malformed data,
and rate limits MUST NOT destabilize the rest of the system.

### IV. Explicit Contracts and Compatibility
Shared contracts—including API behavior, database schema, permission catalog, application
defaults, and scheduler registry—MUST have a canonical source and consistent enforcement by
their producers and consumers. Contract changes MUST update affected callers and compatibility
documentation together. Backend changes MUST preserve the documented Domain, Application,
Infrastructure, and host boundaries. Rationale: operators and integrations depend on
consistent behavior across the API, Worker, Webhook, Migrator, and web client.

### V. Verifiable Changes and Operational Observability
Changes affecting authorization, persistence, incident lifecycle, integrations, scheduling, or
outbound communications MUST be verified with automated tests when a suitable test harness
exists; otherwise, the strongest deterministic checks available MUST be run and the limitation
reported. Runtime failures MUST leave actionable diagnostic evidence, and changed user-facing
or operational behavior MUST be reflected in the canonical documentation. Rationale: reliable
operations require evidence that behavior works and enough context to diagnose failures.

## Architecture, Data, and Security Constraints

- The active C# runtime uses .NET 10, a modular backend, and the retained React/Vite web
  client. Backend work MUST follow the dependency direction documented in
  `Documentation/ARCHITECTURE.md`: Domain contains transport- and persistence-independent
  rules; Application owns use cases and narrow ports; Infrastructure implements adapters;
  API, Worker, Webhook, and Migrator are host/composition roots.
- EF Core migrations are the sole schema authority for the C# runtime. The Alembic
  `20261125_0025` adoption baseline and its normalized schema snapshot MUST NOT be edited or
  regenerated. Schema changes MUST use forward migrations and preserve the documented
  adoption and restore compatibility boundaries.
- The `dev` and `dev-c` Compose projects and SQLite data directories MUST remain isolated:
  `noc-ifc-dev` uses `./data-dev`, and `noc-ifc-dev-c` uses `./data-dev-c`. No branch or
  Compose project may be redirected to another project's database or backup directory.
- Environment secrets and backup-encryption keys MUST remain outside version control.
  Production data and plaintext database exports MUST NOT be added to the repository;
  encrypted backups and their keys MUST be protected separately.

## Development Workflow and Quality Gates

- Before changing files, inspect the current branch and worktree and preserve unrelated user
  changes. Stage or publish only files intended for the requested change.
- User-visible, API, schema, deployment, and operational changes MUST update the applicable
  canonical documentation under `Documentation/`.
- Run `dotnet test` for backend changes and `npm run build` from `web/` for frontend changes.
  Schema changes MUST be checked against a fresh database and the applicable upgrade,
  adoption, or restore path using disposable data. Deployment changes MUST include the
  relevant Compose and health/readiness checks. Run `git diff --check` before completing a
  change, and report checks that could not be run.
- Tests under `tests/` are local-only by project policy and MUST NOT be staged or re-added to
  version control unless the user explicitly requests it.
- Before database migration, restore, release, or destructive administrative work, create and
  verify a backup. Verify service health and review relevant logs after maintenance; do not
  claim a check passed unless it was run.

## Governance

This Constitution is the governing project policy. Specifications, plans, tasks,
implementation decisions, reviews, and operational guidance MUST comply with it. When a
lower-level artifact conflicts with a principle, resolve the conflict by changing that artifact
or explicitly amending this Constitution; do not silently waive or dilute a principle.

Amendments MUST state their rationale, affected principles or sections, compatibility impact,
and any required migration or transition plan. A project maintainer MUST approve an amendment
before it is treated as governing policy. The amendment MUST update this document's version
and date. The temporary Sync Impact Report at the top is for review and MUST be removed before
committing the amended Constitution.

Versioning follows semantic versioning: MAJOR increments for backward-incompatible
governance changes, including principle removals or redefinitions; MINOR increments when a
principle or section is added or materially expanded; PATCH increments for clarifications and
editorial changes that do not alter obligations.

Specifications and plans MUST identify applicable principles. Implementation reviews MUST
verify compliance using the relevant tests, build results, migration checks, documentation, or
operational evidence. Any approved exception MUST identify its scope, rationale, compensating
controls, and expiry or review point; silent exceptions are not permitted.

**Version**: 1.0.0 | **Ratified**: TODO(RATIFICATION_DATE): original adoption date unknown;
confirm with project maintainer | **Last Amended**: 2026-12-09
