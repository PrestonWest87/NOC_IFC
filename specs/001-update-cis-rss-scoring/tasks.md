---

description: "Implementation tasks for consistent CIS and RSS article scoring"
---

# Tasks: Consistent CIS and RSS Article Scoring

**Input**: Design documents from `specs/001-update-cis-rss-scoring/`

**Prerequisites**: `plan.md`, `spec.md`, `research.md`, `data-model.md`, `contracts/article-scoring.md`, and `quickstart.md`.

**Verification**: Use the tracked xUnit projects under `qa/`, `dotnet test NocIfc.sln`, and `npm run build` from `web/`. Tests under `tests/` are local-only and MUST NOT be staged or re-added.

**Organization**: Tasks are grouped by the two P1 user stories. Shared types, schema, and source-freshness storage are foundational prerequisites. Each story has an independent test and verification tasks; no test-first ordering is imposed.

## Path Conventions

- Backend source: `src/NocIfc.Domain/`, `src/NocIfc.Application/`, `src/NocIfc.Infrastructure/`, and existing hosts under `src/NocIfc.*`.
- Frontend: `web/src/`.
- Tracked tests: `qa/NocIfc.Application.Tests/` and `qa/NocIfc.Api.Tests/`.
- Canonical user and source documentation: `Documentation/`.
- Feature-specific contracts and design references: `specs/001-update-cis-rss-scoring/`.

## Phase 1: Setup (Feature Integration)

**Purpose**: Prepare non-production evaluation data in the existing test project. Do not initialize a project or recreate existing infrastructure.

- [X] T001 Create a synthetic provisional calibration corpus in `qa/NocIfc.Application.Tests/ArticleScoringReferenceCases.cs`: at least 100 article cases with labels for relevance, severity, evidence, freshness, and source tier, plus at least 30 Global/Internal/Unified CIS cases covering every C/L rule, auto/manual/hybrid mode, countermeasure/offset behavior, score boundary, missing/stale source, and healthy-empty source. Mark analyst review as pending and do not claim SC-002 is met until reviewed; do not copy production data.

---

## Phase 2: Foundational (Blocking Prerequisites)

**Purpose**: Add shared score contracts, persistence, and source freshness that both stories require. No user-story work starts until this phase is complete.

- [X] T002 [P] Add article score status, band, factor, confidence, and assessment value types in `src/NocIfc.Domain/Threat/ArticleScoreAssessment.cs` and update `src/NocIfc.Domain/Threat/ThreatArticle.cs`; follow `specs/001-update-cis-rss-scoring/data-model.md` §1 for `Article.Score`, `Article.ScoreBase`, `Article.ManualScoreBoost`, `Article.LegacyScore`, `Article.ScoreStatus`, `Article.ScoreMethodVersion`, `Article.ScoreAssessedAt`, and `Article.ScoreDetailsJson`.
- [X] T003 [P] Add `CisRiskAssessment` and the shared score-to-level mapper in `src/NocIfc.Domain/Dashboard/CisRiskAssessment.cs`; implement the canonical fields and constraints in `specs/001-update-cis-rss-scoring/data-model.md` §5: `CisRiskAssessment.Scope`, `CisRiskAssessment.Score`, `CisRiskAssessment.Level`, `CisRiskAssessment.Status`, `CisRiskAssessment.AsOf`, `CisRiskAssessment.Evidence`, `CisRiskAssessment.Components`, and `CisRiskAssessment.Adjustments`.
- [X] T004 Add persistence properties for article assessments, feed reliability, source sync status, and internal scoring details in `src/NocIfc.Infrastructure/Persistence/EntityFramework/Entities/Article.cs`, `src/NocIfc.Infrastructure/Persistence/EntityFramework/Entities/FeedSource.cs`, `src/NocIfc.Infrastructure/Persistence/EntityFramework/Entities/InternalRiskSnapshot.cs`, new `src/NocIfc.Infrastructure/Persistence/EntityFramework/Entities/ThreatSourceSyncState.cs`, and `src/NocIfc.Infrastructure/Persistence/EntityFramework/NocIfcDbContext.cs`; use `specs/001-update-cis-rss-scoring/data-model.md` §§1–4 as the canonical definitions for `Article.Score`, `Article.ScoreBase`, `Article.ManualScoreBoost`, `Article.LegacyScore`, `Article.ScoreStatus`, `Article.ScoreMethodVersion`, `Article.ScoreAssessedAt`, `Article.ScoreDetailsJson`, `FeedSource.Id`, `FeedSource.Url`, `FeedSource.Name`, `FeedSource.IsActive`, `FeedSource.ReliabilityTier`, `ThreatSourceSyncState.SourceKey`, `ThreatSourceSyncState.SourceKind`, `ThreatSourceSyncState.LastAttemptAt`, `ThreatSourceSyncState.LastSuccessAt`, `ThreatSourceSyncState.LastFailureKind`, `ThreatSourceSyncState.LastHttpStatus`, `ThreatSourceSyncState.LastDurationMs`, `ThreatSourceSyncState.ItemsSeen`, `ThreatSourceSyncState.ItemsAdded`, and `InternalRiskSnapshot.ScoringDetailsJson`.
- [X] T005 Add `20261210184130_AddArticleScoringAndSourceSync.cs` under `src/NocIfc.Infrastructure/Persistence/EntityFramework/Migrations/` and update `src/NocIfc.Infrastructure/Persistence/EntityFramework/Migrations/NocIfcDbContextModelSnapshot.cs`; apply the canonical defaults/bounds for `Article.Score`, `Article.ScoreBase`, `Article.ManualScoreBoost`, `Article.LegacyScore`, `Article.ScoreStatus`, `Article.ScoreMethodVersion`, `Article.ScoreAssessedAt`, `Article.ScoreDetailsJson`, `FeedSource.ReliabilityTier`, `ThreatSourceSyncState.SourceKey`, `ThreatSourceSyncState.SourceKind`, `ThreatSourceSyncState.LastAttemptAt`, `ThreatSourceSyncState.LastSuccessAt`, `ThreatSourceSyncState.LastFailureKind`, `ThreatSourceSyncState.LastHttpStatus`, `ThreatSourceSyncState.LastDurationMs`, `ThreatSourceSyncState.ItemsSeen`, `ThreatSourceSyncState.ItemsAdded`, and `InternalRiskSnapshot.ScoringDetailsJson` from `specs/001-update-cis-rss-scoring/data-model.md` §§1–4; copy each pre-rescore effective score to `Article.LegacyScore`, and leave the baseline migration and adoption snapshot unchanged.
- [X] T006 [P] Add the source-state value type in `src/NocIfc.Domain/Threat/ThreatSourceSyncState.cs`, `IThreatSourceSyncStore` in `src/NocIfc.Application/Abstractions/Threat/IThreatSourceSyncStore.cs`, and `SqliteThreatSourceSyncStore` in `src/NocIfc.Infrastructure/Persistence/Sqlite/SqliteThreatSourceSyncStore.cs`; persist the exact `ThreatSourceSyncState.SourceKey`, `ThreatSourceSyncState.SourceKind`, `ThreatSourceSyncState.LastAttemptAt`, `ThreatSourceSyncState.LastSuccessAt`, `ThreatSourceSyncState.LastFailureKind`, `ThreatSourceSyncState.LastHttpStatus`, `ThreatSourceSyncState.LastDurationMs`, `ThreatSourceSyncState.ItemsSeen`, and `ThreatSourceSyncState.ItemsAdded` fields and constraints from `specs/001-update-cis-rss-scoring/data-model.md` §3.
- [X] T007 Implement source freshness classification in `src/NocIfc.Application/Features/Threat/ThreatSourceFreshnessQueries.cs`; derive `current`, `empty`, `degraded`, `stale`, `error`, `disabled`, and `unknown` from the canonical `ThreatSourceSyncState` fields and schedule windows in `specs/001-update-cis-rss-scoring/data-model.md` §3.
- [X] T008 Add migration and source-state tests in `qa/NocIfc.Application.Tests/EntityFrameworkMigrationTests.cs`, new `qa/NocIfc.Application.Tests/SqliteThreatSourceSyncStoreTests.cs`, and new `qa/NocIfc.Application.Tests/ThreatSourceFreshnessQueriesTests.cs`; verify defaults, constrained fields from `data-model.md` §§1–4, healthy-empty versus failed polls, stale windows, and retry-safe upserts.

**Checkpoint**: Shared contracts and persistence are ready; both user stories can start.

---

## Phase 3: User Story 1 - Trustworthy CIS levels across briefs (Priority: P1)

**Goal**: Global, Internal, and Unified briefs show stable calculated scores/levels, evidence, and incomplete-source status; generated narrative cannot replace those results.

**Independent Test**: Run the 30+ CIS reference cases through Global, Internal, and Unified calculations and brief generation. Compare all displayed numeric values and levels to the approved cases, including missing/stale/healthy-empty inputs and partial generation failures.

### Implementation for User Story 1

- [X] T009 [P] [US1] Implement the Global Cyber and Physical `C`/`L` decision tables, `C + L - S - N` score, manual/hybrid adjustments, and Global max roll-up in `src/NocIfc.Application/Features/Dashboard/ExecutiveIntelQueries.cs` and `src/NocIfc.Infrastructure/Persistence/Sqlite/SqliteExecutiveIntelStore.cs` exactly as defined under CIS Scoring Policy in `specs/001-update-cis-rss-scoring/spec.md`; use `Article.Score`, `Article.ScoreStatus`, `Article.ScoreDetailsJson`, and `CisRiskAssessment.Scope`, `Score`, `Level`, `Status`, `AsOf`, `Evidence`, `Components`, and `Adjustments` from `specs/001-update-cis-rss-scoring/data-model.md` §§1 and 5, count independent event groups once, and fix the unreachable physical-criticality path.
- [X] T010 [P] [US1] Implement the Internal automatic criticality percentage thresholds, critical/total event-group lethality thresholds, `C + L - S - N` formula, manual/hybrid handling, and partial-inventory behavior in `src/NocIfc.Application/Features/Dashboard/InternalRiskScoringCommands.cs`, `src/NocIfc.Domain/Dashboard/InternalRiskData.cs`, and `src/NocIfc.Infrastructure/Persistence/Sqlite/SqliteInternalRiskStore.cs` exactly as defined under CIS Scoring Policy in `specs/001-update-cis-rss-scoring/spec.md`; require a version-aware asset match, prevent an uncertain article from independently increasing risk, and persist `Article.Score`, `Article.ScoreStatus`, `Article.ScoreDetailsJson`, `InternalRiskSnapshot.ScoringDetailsJson`, and `CisRiskAssessment.Scope`, `Score`, `Level`, `Status`, `AsOf`, `Evidence`, `Components`, and `Adjustments` as defined in `specs/001-update-cis-rss-scoring/data-model.md` §§1, 4, and 5.
- [X] T011 [US1] Calculate the Unified score/status from the available Global and Internal components in `src/NocIfc.Application/Features/Dashboard/UnifiedBriefGenerationCommands.cs`; use the canonical `CisRiskAssessment.Score`, `CisRiskAssessment.Level`, `CisRiskAssessment.Status`, `CisRiskAssessment.AsOf`, and `CisRiskAssessment.Components` fields in `specs/001-update-cis-rss-scoring/data-model.md` §5 and mark missing/stale components partial instead of zero risk.
- [X] T012 [US1] Add deterministic CIS blocks to `src/NocIfc.Application/Features/Dashboard/GlobalBriefGenerationCommands.cs`, `src/NocIfc.Application/Features/Dashboard/InternalBriefGenerationCommands.cs`, and `src/NocIfc.Application/Features/Dashboard/UnifiedBriefGenerationCommands.cs`; include calculated values from `CisRiskAssessment.Scope`, `CisRiskAssessment.Score`, `CisRiskAssessment.Level`, `CisRiskAssessment.Status`, `CisRiskAssessment.AsOf`, `CisRiskAssessment.Evidence`, `CisRiskAssessment.Components`, and `CisRiskAssessment.Adjustments` in `specs/001-update-cis-rss-scoring/data-model.md` §5, and prevent generated prose from assigning a conflicting level.
- [X] T013 [US1] Reject any failed or incomplete map/reduce batch before synthesis/save in `src/NocIfc.Application/Features/Dashboard/GlobalBriefGenerationCommands.cs` and `src/NocIfc.Application/Features/Dashboard/UnifiedBriefGenerationCommands.cs`; retain the prior successful brief and expose the generation failure.

### Verification for User Story 1

- [X] T014 [P] [US1] Extend `qa/NocIfc.Application.Tests/ExecutiveIntelQueriesTests.cs` and `qa/NocIfc.Application.Tests/SqliteExecutiveIntelStoreTests.cs` with a case for every Global Cyber/Physical `C`/`L` table row, shared score boundaries, uncertain events with/without corroboration, independent-event counting, manual/hybrid overrides, source completeness, healthy-empty inputs, and repeatability.
- [X] T015 [P] [US1] Extend `qa/NocIfc.Application.Tests/InternalRiskScoringCommandsTests.cs` and `qa/NocIfc.Application.Tests/SqliteInternalRiskStoreTests.cs` with every Internal `C`/`L` threshold, exact product/version matches, no-match threats, uncertain articles with/without corroboration or exact match, stale/missing inventory, and `InternalRiskSnapshot.ScoringDetailsJson` behavior from `specs/001-update-cis-rss-scoring/data-model.md` §4.
- [X] T016 [P] [US1] Extend `qa/NocIfc.Application.Tests/GlobalBriefGenerationCommandsTests.cs`, `qa/NocIfc.Application.Tests/InternalBriefGenerationCommandsTests.cs`, and `qa/NocIfc.Application.Tests/UnifiedBriefGenerationCommandsTests.cs` to assert the C/L/S/N breakdown matches the assessment, the Unified score is the maximum available component, source completeness and narrative conflict handling, failed-batch rejection, and preservation of the last successful brief.

**Checkpoint**: User Story 1 is independently testable with the current RSS score source; the brief levels are deterministic and consistent with their risk assessments.

---

## Phase 4: User Story 2 - Relevant, explainable RSS triage (Priority: P1)

**Goal**: RSS articles receive contextual, explainable scores and bands; feed health and unscored status are visible; the new score is consumed consistently by triage and risk workflows.

**Independent Test**: Score the reviewed article corpus, verify at least 90% analyst-approved band agreement and no more than 5% unrelated/context-only articles in CRITICAL, then exercise feed status, cross-feed grouping, manual boosts, unscored visibility, and downstream score gates.

### Implementation for User Story 2

- [X] T017 [P] [US2] Implement deterministic contextual scoring in new `src/NocIfc.Application/Features/Threat/ArticleScorer.cs`; use bounded RSS text and the canonical source fields `Article.Id`, `Article.Title`, `Article.Summary`, `Article.Link`, `Article.PublishedDate`, `Article.Source`, `Article.Category`, `Article.KeywordsFound`, `Article.IsPinned`, and `Article.StoryGroup` from `specs/001-update-cis-rss-scoring/data-model.md` §1, and return separate factor explanations, confidence, status, score version, and automated score.
- [ ] T018 [US2] Calibrate and freeze method-version-2 weights for relevance, severity/local impact, evidence strength, source quality, and freshness in `src/NocIfc.Application/Features/Threat/ArticleScorer.cs` against the analyst-reviewed cases in `qa/NocIfc.Application.Tests/ArticleScoringReferenceCases.cs`; meet `spec.md` SC-002 without treating confidence as probability or using production data.
- [X] T019 [P] [US2] Extend the existing RSS feed contract and merge import in `src/NocIfc.Domain/Threat/RssCatalog.cs`, `src/NocIfc.Api/Contracts/RssSettingsContracts.cs`, `src/NocIfc.Api/Contracts/SettingsReferenceDirectoryContracts.cs`, `src/NocIfc.Application/Features/Threat/RssSettingsCommands.cs`, `src/NocIfc.Infrastructure/Persistence/Sqlite/SqliteRssSettingsStore.cs`, and `src/NocIfc.Api/Controllers/SettingsReferenceDirectoriesController.cs`; use `specs/001-update-cis-rss-scoring/data-model.md` §2 for `FeedSource.Id`, `FeedSource.Url`, `FeedSource.Name`, `FeedSource.IsActive`, and `FeedSource.ReliabilityTier`, preserving legacy `url,name` CSV behavior.
- [X] T020 [US2] Add `reliability_tier` selection and legacy CSV export/import behavior to `web/src/pages/admin/RssSection.tsx`; keep writes within the existing administrator-only RSS settings flow and display `unknown` distinctly from low reliability.
- [X] T021 [US2] Integrate `ArticleScorer` and per-feed status in `src/NocIfc.Application/Features/Threat/RssFeedFetchCommands.cs`; pass the canonical `FeedSource.Id` and `FeedSource.ReliabilityTier` from `specs/001-update-cis-rss-scoring/data-model.md` §2, persist `ThreatSourceSyncState.SourceKey`, `ThreatSourceSyncState.SourceKind`, `ThreatSourceSyncState.LastAttemptAt`, `ThreatSourceSyncState.LastSuccessAt`, `ThreatSourceSyncState.LastFailureKind`, `ThreatSourceSyncState.LastHttpStatus`, `ThreatSourceSyncState.LastDurationMs`, `ThreatSourceSyncState.ItemsSeen`, and `ThreatSourceSyncState.ItemsAdded` from §3, and mark an individual scoring failure unscored without dropping unrelated accepted articles.
- [X] T022 [P] [US2] Record CISA and crime outcomes in `CisaKevSyncCommands` and `CrimeDataSyncCommands` through the shared `IThreatSourceSyncStore`/`SqliteThreatSourceSyncStore`; persist the canonical source-state fields and distinguish successful empty polls from failures.
- [X] T023 [US2] Persist score assessment, status, method version, assessment time, legacy value, and manual boost when inserting or updating RSS articles in `src/NocIfc.Infrastructure/Persistence/Sqlite/SqliteRssIngestionStore.cs`; use the canonical `Article` score fields and preserve existing article data.
- [X] T024 [US2] Populate stable cross-feed event groups in `SqliteRssIngestionStore` per FR-010: group shared CVEs or same-category articles within 24 hours whose normalized titles meet the 90% character-LCS threshold (titles over 128 characters require equality); count one event, credit only distinct publisher hosts, delete no member articles, and include the earliest publication date in title-only IDs to avoid collisions between separate same-title events.
- [X] T025 [P] [US2] Replace raw live/low score conditions with shared priority bands in `SqliteThreatArticleStore` and `SqliteDangerZoneStore`, preserving retention age and pin behavior.
- [X] T026 [P] [US2] Replace raw score conditions with shared bands in `SqliteArticleEnrichmentStore`, `SqliteDailyBriefingStore`, `SqliteOperationalDashboardStore`, and `SqliteAiopsSitrepActionStore`, preserving each consumer's purpose.
- [X] T027 [US2] Update remaining article-derived risk/IOC gates to use shared bands/status, with uncertain evidence eligible only after distinct-source corroboration or a separate exact advisory/asset match.
- [X] T028 [US2] Add the `score_assessment` API projection and `unscored` article view while preserving existing article actions and permissions.
- [X] T029 [US2] Display factor explanations, confidence/status, legacy score, boost, and the Unscored view in RSS triage.
- [X] T030 [US2] Implement bounded resumable rescoring with 100-row transactions, legacy-score preservation, separate manual boosts, neutral unknown quality for unmapped history, and unchanged article source/content/pin/group fields.
- [X] T031 [US2] Add `rescore-articles --dry-run` and explicit `--apply --maintenance-confirmed` Migrator commands; apply requires operator-confirmed backup and stopped API/Worker/Webhook writers.

### Verification for User Story 2

- [X] T032 [P] [US2] Add scorer, ingestion, and shared-band tests for contextual/negative cases, exact boundaries, bounded evidence, uncertainty/unscored outcomes, per-article failures, explanations, and non-destructive cross-feed groups.
- [X] T033 [P] [US2] Test tier allowlists/legacy CSV behavior, CISA/crime outcomes, source-state persistence/freshness, empty polls, and bounded failure state.
- [X] T034 [P] [US2] Test shared priority thresholds across article browsing, retention, enrichment, dashboard, daily briefing, and AIOps consumers, including unscored visibility and pin behavior.
- [X] T035 [P] [US2] Test dry-run no-write, 100-row batches, interrupted/resumed processing, exact legacy-score preservation, score fields/details, unknown source tier, manual boost, and unchanged article content/state; verify migration preservation.
- [X] T036 [P] [US2] Test article-score and RSS-tier API projections, unscored filtering, administrator-only feed-tier writes, article action authorization, and Global assessment serialization.

**Checkpoint**: User Story 2 is independently testable in RSS triage; after the User Story 1 integration, the same assessment and bands are used by Global, Internal, and Unified risk workflows.

---

## Phase 5: Polish & Cross-Cutting Concerns

**Purpose**: Update operator references and verify the feature end-to-end on isolated data.

- [X] T037 Update operator and source references in `Documentation/API.md`, `Documentation/DATABASE_SCHEMA.md`, `Documentation/DATA_FLOWS.md`, `Documentation/USER_GUIDE.md`, `Documentation/FRONTEND.md`, `Documentation/MAINTENANCE.md`, `Documentation/TROUBLESHOOTING.md`, `Documentation/OPERATIONS_REFERENCE.md`, `Documentation/SCHEDULER.md`, `Documentation/MIGRATION_COMPATIBILITY.md`, `Documentation/src/NocIfc.Application/Features/Threat/KeywordScorer.md`, `Documentation/src/NocIfc.Application/Features/Threat/RssFeedFetchCommands.md`, `Documentation/src/NocIfc.Application/Features/Threat/ArticleScorer.md`, `Documentation/src/NocIfc.Application/Features/Threat/ThreatSourceFreshnessQueries.md`, `Documentation/src/NocIfc.Application/Features/Threat/ArticleRescoreCommands.md`, `Documentation/src/NocIfc.Application/Features/Dashboard/ExecutiveIntelQueries.md`, `Documentation/src/NocIfc.Application/Features/Dashboard/InternalRiskScoringCommands.md`, `Documentation/src/NocIfc.Application/Features/Dashboard/GlobalBriefGenerationCommands.md`, `Documentation/src/NocIfc.Application/Features/Dashboard/InternalBriefGenerationCommands.md`, `Documentation/src/NocIfc.Application/Features/Dashboard/UnifiedBriefGenerationCommands.md`, `Documentation/src/NocIfc.Domain/Threat/ArticleScoreAssessment.md`, `Documentation/src/NocIfc.Domain/Threat/ThreatSourceSyncState.md`, `Documentation/src/NocIfc.Domain/Dashboard/CisRiskAssessment.md`, `Documentation/src/NocIfc.Infrastructure/Persistence/Sqlite/SqliteThreatSourceSyncStore.md`, and `Documentation/src/NocIfc.Infrastructure/Persistence/EntityFramework/Migrations/README.md`; remove obsolete rescore/scorer-reload descriptions and document bands, source freshness, legacy score handling, and Migrator maintenance steps.
- [X] T038 Run the complete `dotnet test NocIfc.sln` suite and fresh/upgrade migration coverage using the .NET 10 Docker SDK because the host SDK is unavailable; confirm the immutable baseline/adoption snapshot is unchanged.
- [ ] T039 Node 22 frontend Docker production build and `docker compose config` pass; still smoke-test the Unscored view, score details, RSS tier import, and all three rendered CIS blocks in the browser.
- [X] T040 Follow `quickstart.md` on a disposable SQLite database: verified a SQLite backup, dry-run no-write, apply with writers absent, legacy/boost preservation, unknown-tier fallback, and retry after correcting an unscored article. Interruption/recovery is covered by the rescore command test.
- [X] T041 `git diff --check` and repository-root `git status` reviewed; no local-only `tests/` files, production database, or staged changes are present. Pre-existing untracked integration/audit notes remain untouched.

---

## Dependencies & Execution Order

### Phase Dependencies

- **Setup (Phase 1)**: T001 creates non-production fixtures; no project or infrastructure initialization is needed.
- **Foundational (Phase 2)**: Depends on T001. T002 and T003 can run in parallel; T004 depends on both; T005 and T006 follow the shared entities; T007 depends on the sync store; T008 verifies the completed foundation. This phase blocks both stories.
- **User Story 1 (Phase 3)**: Depends on Phase 2. Global and Internal calculations (T009/T010) can run in parallel; Unified and brief composition depend on both.
- **User Story 2 (Phase 4)**: Depends on Phase 2 and follows User Story 1 for the cross-consumer risk integration. The scorer, feed settings, and CISA/crime status producers have independent files; RSS fetching and storage depend on those contracts.
- **Polish (Phase 5)**: Depends on both stories; final tests/builds/rescore smoke run against the completed implementation.

### User Story Dependencies

- **User Story 1 (P1)**: Can start after Phase 2; no dependency on User Story 2. It uses existing article score inputs and proves the CIS/brief contract independently.
- **User Story 2 (P1)**: Article scoring and RSS triage can be tested independently after Phase 2. Its final `FR-010` integration into the Global/Internal consumers depends on User Story 1's shared CIS assessment contract and must not duplicate its calculation.

### Within Each User Story

- Implement shared types and persistence before dependent use cases.
- Implement Global and Internal calculations before the Unified maximum roll-up and deterministic brief blocks.
- Implement the contextual scorer and feed tier before ingestion integration; implement score persistence before query/consumer updates.
- Implement the offline rescore service before the Migrator CLI adapter.
- Run focused tests after their implementation dependencies; no test-first ordering is required.
- Complete each story's independent tests before beginning the next story's shared-consumer integration.

### Parallel Opportunities

- T002 and T003 can run in parallel after T001 because they touch separate Domain files.
- T005 migration generation and T006 source-sync adapter can run in parallel after T004.
- T009 Global and T010 Internal calculations can run in parallel after Phase 2.
- T014–T016 are separate focused verification files and can run in parallel after User Story 1 implementation.
- T017 scorer, T019 feed settings backend, and T022 CISA/crime status producers can be worked on in parallel after Phase 2; dependent integration tasks follow them.
- T025 and T026 update separate query-store groups and can run in parallel after the shared band contract.
- T032–T036 use separate test files and can run in parallel after their corresponding implementation tasks.

## Parallel Examples

### User Story 1

```text
After Phase 2:
Task T009: Global CIS inputs and score calculation in ExecutiveIntelQueries.cs
Task T010: Internal asset scoring and snapshot details in InternalRiskScoringCommands.cs

After both calculations:
Task T014: Global reference tests in ExecutiveIntelQueriesTests.cs / SqliteExecutiveIntelStoreTests.cs
Task T015: Internal match and snapshot tests in InternalRiskScoringCommandsTests.cs / SqliteInternalRiskStoreTests.cs
Task T016: Brief rendering and failure tests in the three brief-generation test files
```

### User Story 2

```text
After Phase 2:
Task T017: Deterministic ArticleScorer in src/NocIfc.Application/Features/Threat/ArticleScorer.cs
Task T019: RSS reliability-tier import contract in RssSettingsCommands.cs / SqliteRssSettingsStore.cs
Task T022: CISA/crime source-state updates in the sync commands and shared status store

After the shared band contract:
Task T025: Article triage and retention queries in SqliteThreatArticleStore.cs / SqliteDangerZoneStore.cs
Task T026: Enrichment, daily-brief, dashboard-count, and handoff queries in their SQLite stores
```

## Implementation Strategy

### MVP First (User Story 1 Only)

1. Complete Phase 1 and Phase 2.
2. Complete Phase 3: Global, Internal, and Unified CIS values and deterministic brief blocks.
3. **Stop and validate** the 30+ CIS reference cases, partial-source behavior, and last-successful-brief preservation.
4. This MVP aligns risk levels across briefs while retaining current RSS scoring until User Story 2 is delivered.

### Incremental Delivery

1. Complete setup and foundation; verify additive schema and source-status rules.
2. Deliver User Story 1 and validate CIS/brief consistency independently.
3. Deliver User Story 2, replace RSS scoring, integrate shared bands, and safely rescore retained articles.
4. Complete cross-cutting docs, tests, web build, and disposable rescore validation.

## Notes

- Every constrained persisted field is cited to `data-model.md` and its exact `Entity.field` in an implementing task; schema tasks do not restate or alter the canonical bounds.
- Do not edit the EF Core baseline/adoption schema, run rescoring on live data without a verified backup and stopped writers, or use/stage the local-only `tests/` directory.
- Historical boost provenance is unknown: preserve prior effective score, never infer a prior boost, and keep new boost values separate.
