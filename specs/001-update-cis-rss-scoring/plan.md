# Implementation Plan: Consistent CIS and RSS Article Scoring

**Branch**: `dev-cis` | **Date**: 2026-12-10 | **Spec**: [spec.md](spec.md)

**Input**: Feature specification in `specs/001-update-cis-rss-scoring/spec.md`

## Summary

Replace keyword-sum-only RSS scoring with a versioned, deterministic contextual assessment that explains relevance, severity/local impact, evidence strength, source quality, and freshness. Reuse one named article-priority policy across RSS triage and risk consumers. Preserve the existing score ranges and use the spec's explicit C/L/S/N component matrix as the single CIS calculation contract; add per-feed source reliability and freshness state, and render deterministic CIS scores outside generated narrative. Re-score retained articles through a bounded, resumable Migrator command; preserve prior effective scores as legacy values because their historical boost amounts cannot be recovered. No model or external scoring service is added.

## Technical Context

**Language/Version**: .NET SDK 10.0.100; TypeScript 7.0.2; React 18.3.1; Vite 8.4.1.

**Primary Dependencies**: Existing ASP.NET Core MVC, EF Core, SQLite, React, and Vite dependencies. No new package is required.

**Storage**: SQLite. EF Core migrations own additive changes to article scoring details, feed reliability, source sync status, and internal snapshot scoring details.

**Testing**: `dotnet test NocIfc.sln`; `npm run build` from `web/`; targeted application/API and EF migration tests in tracked `qa/` projects. Do not use or stage the local-only `tests/` tree.

**Target Platform**: Linux containers through the existing `dev` Docker Compose project.

**Project Type**: C# modular monolith (API, Worker, Webhook, Migrator) with a React/Vite SPA.

**Performance Goals**: Article scoring makes no remote calls and stays within the existing bounded feed response and article-query limits. Rescoring processes at most 100 articles per transaction, reports progress, and can safely resume without loading the complete article corpus.

**Constraints**: Preserve the −8..+8 CIS score and five named levels, the 0–100 article score, current feed and article authorization boundaries, and the `dev`/`dev-c` data isolation. Add forward EF migrations only; do not edit the baseline migration or adoption schema. Keep generated evidence explanations and persisted sync errors bounded and secret-safe.

**Scale/Scope**: Existing RSS feeds and retained articles; current Global 24-hour and Internal 30-day evidence windows; current dashboard briefs and article triage. The feature adds no feed source, risk domain, model-training workflow, or scoring provider.

## Constitution Check

*GATE: Must pass before Phase 0 research. Re-check after Phase 1 design.*

### Pre-research gate

- **I. Operational Integrity and Data Preservation — PASS**: Rescoring changes derived values only, preserves each pre-rescore effective score in `legacy_score`, does not delete articles, and resumes by score-method version. Run it against a verified backup with writer hosts stopped.
- **II. Authorization at Every Server Boundary — PASS**: Feed reliability remains writable through the existing administrator-only RSS import flow. Existing article actions and user-scoped reads retain their server checks. Rescoring is an offline maintenance command, not a new unprotected route.
- **III. Bounded and Resilient Integrations — PASS**: The authoritative scorer is local and deterministic. Feed/CISA/crime failures are recorded independently; healthy empty results are distinct from failures; article ingestion continues for unrelated feeds.
- **IV. Explicit Contracts and Compatibility — PASS**: One score/band contract is shared by ingestion, queries, risk calculations, briefs, API projections, and the web client. Schema updates are additive and leave the baseline/adoption snapshots immutable.
- **V. Verifiable Changes and Operational Observability — PASS**: Add unit, store, migration, API, and UI verification; record score method and source freshness; update canonical `Documentation/` references.

**Pre-research result**: PASS. No constitution exception is required.

### Post-design gate

- **I — PASS**: Historical effective scores are retained verbatim as legacy values. No historical manual-boost amount is guessed. New score and boost values are separate; the one-time rescore is idempotent, bounded, and backup-first.
- **II — PASS**: No new public write route is introduced. Existing Settings/RSS administrator checks and article action permissions remain authoritative.
- **III — PASS**: Per-source sync state distinguishes success-with-zero-items from failure, uses configured schedule windows, and reuses established regional freshness rules. Rescore and explanation sizes are bounded.
- **IV — PASS**: RSS CSV/API, score details, CIS brief blocks, migration fields, and all consumers are documented from this plan's contracts and data model.
- **V — PASS**: `quickstart.md` defines migration, rescore, scenario, and build checks; the affected tracked test projects and source-aligned docs are identified.

**Post-design result**: PASS for the implementation design. CIS component thresholds and level boundaries are fixed by the specification's CIS Scoring Policy and covered by provisional synthetic cases. Article factor weights are not calibrated for release: T018 remains blocked until analysts review the corpus and the measured SC-002 criteria are met.

## Design Decisions

1. **Deterministic article assessment is authoritative.** Score bounded RSS title/summary and source metadata using contextual, explainable factors; do not call an LLM or train a classifier. Existing weighted keywords remain one signal, not the total score.
2. **Use four non-overlapping priority bands:** `low` 0–39, `watch` 40–49, `high` 50–79, and `critical` 80–100 (the UI may capitalize labels). The boundaries preserve current 40/50/80 consumer cutoffs. Factor weights are versioned and calibrated against a reviewed sample; fixed boundaries are verified on that sample. Confidence is a label, not a claimed probability.
3. **Keep source reliability separate from claim confidence.** Add a feed-level `reliability_tier` (`unknown`, `low`, `medium`, `high`) with `unknown` neutral by default. Keep article freshness as a bounded score factor and visible timestamp; it does not automatically expire unresolved reporting.
4. **Preserve operator actions and legacy values explicitly.** New boosts are recorded separately and included in the effective 0–100 score, preserving current consumer behavior. Before the one-time rescore, copy the old effective score to `legacy_score`. The old schema cannot distinguish boosted and unboosted values, so historic boost amounts remain unknown and are never inferred.
5. **Use the specification's CIS Scoring Policy as the sole component rule table.** Implement its exact automatic Global Cyber, Global Physical, and Internal C/L conditions, the shared `C + L - S - N` equation, existing manual/hybrid overrides, and −8..+8 clamp; include the C/L/S/N contribution breakdown in each assessment. Do not introduce a second threshold table in code or operations docs. Global score is the more severe cyber/physical numeric score; Unified score is the more severe Global/Internal score. Uncertain articles cannot independently raise a CIS component, and missing/stale components are partial rather than zero risk.
6. **Track source freshness where it is currently absent.** Add a latest-state row per active RSS feed plus fixed CISA/crime sources. A fresh successful poll with `items_seen=0` is healthy-empty. A source is stale after twice its configured job interval; regional sources retain their existing source-specific thresholds. An Internal snapshot is stale after twice its configured interval, or 24 hours if that job is disabled/unavailable.
7. **Make rescore a controlled Migrator operation.** Add `rescore-articles --dry-run` and `rescore-articles --apply --maintenance-confirmed`. Apply runs only while API, Worker, and Webhook writers are stopped; it updates derived scores in 100-row transactions and reruns only rows not at the current method version.
8. **Use one cross-feed event identity rule.** Group identical CVEs, or same-category titles published within 24 hours with at least 90% of the existing trim/lowercase character-LCS `TitleRatio`; titles over 128 characters group only when equal. Retain all article records and count one event, with corroboration only across distinct normalized publisher hosts.

## Phase Outline

### Phase 0 — Outline and research (complete)

- Confirm current RSS, Global/ Internal, Unified, persistence, consumers, and tests from the active `dev` source.
- Select deterministic scoring, calibrated article factors, fixed article/CIS bands and the spec's exact component rules, neutral unknown source tier, source sync status, event grouping, and safe historical-score treatment. Alternatives and rationale are in [research.md](research.md).

### Phase 1 — Design and contracts (complete)

- Define score, source sync, snapshot, and computed CIS assessment data in [data-model.md](data-model.md).
- Define article API/settings CSV and brief-output behavior in [contracts/article-scoring.md](contracts/article-scoring.md).
- Provide local validation and maintenance steps in [quickstart.md](quickstart.md).

### Implementation sequence for `/speckit.tasks`

1. Add shared article/CIS score and band contracts with reference fixtures, tests for every CIS component threshold/mode, and pure article-scorer tests.
2. Add EF fields, feed reliability tier, and source-sync persistence using additive migrations; preserve existing baseline/adoption files.
3. Implement contextual assessment, independent event grouping, per-source sync freshness, safe article rescore, and separate future boost storage.
4. Implement the spec's Global/Internal C/L rules and Unified maximum roll-up, render deterministic brief sections, reject incomplete map batches, and preserve last-successful briefs.
5. Update existing API projections, RSS CSV import/export and article detail UI; verify administrator checks and existing boost behavior.
6. Add migration/rescore recovery, source-failure, boundary, cross-consumer, and brief consistency tests; update canonical documentation and run the quickstart checks.

## Project Structure

### Documentation (this feature)

```text
specs/001-update-cis-rss-scoring/
├── plan.md
├── research.md
├── data-model.md
├── quickstart.md
├── contracts/
│   └── article-scoring.md
└── tasks.md              # Created later by /speckit.tasks
```

### Source Code (repository root)

```text
src/
├── NocIfc.Domain/Threat/                         # Article assessment types
├── NocIfc.Domain/Dashboard/                      # CIS assessment and snapshot types
├── NocIfc.Application/Features/Threat/            # Scoring, source status, rescore use case
├── NocIfc.Application/Features/Dashboard/         # Shared CIS results and brief composition
├── NocIfc.Infrastructure/Persistence/EntityFramework/ # Entities and forward migration
├── NocIfc.Infrastructure/Persistence/Sqlite/     # Article, feed, sync-state, snapshot stores
├── NocIfc.Api/Contracts/                         # Existing article/settings response contracts
├── NocIfc.Api/Controllers/                       # Existing routes only
└── NocIfc.Migrator/Program.cs                    # Controlled one-shot article rescore command
web/src/
├── pages/threat-telemetry/ArticleDetail.tsx       # Score factors/status and legacy score
├── pages/admin/RssSection.tsx                    # Reliability-tier CSV/import display
└── pages/dashboard/                              # Explicit CIS blocks in relevant views
qa/
├── NocIfc.Application.Tests/
└── NocIfc.Api.Tests/
Documentation/                                    # Source-aligned behavior and migration docs
```

**Structure Decision**: Keep the feature in existing Domain/Application/Infrastructure/host layers and existing React pages. Do not add a service, new scoring provider, training project, or new public route. The Migrator hosts only the controlled historical rescore operation.

## Complexity Tracking

No constitution violations or extra projects require justification. The added source-state record and scoring fields directly support the specified freshness, explanation, and safe-rescore behavior.
