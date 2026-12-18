# Data Model: Consistent CIS and RSS Article Scoring

**Feature**: [spec.md](spec.md)
**Schema authority**: EF Core migrations for the active C# runtime. All changes are additive; the baseline migration and adoption snapshot remain immutable.

## 1. Article (`Article` / `articles`)

One persisted article from an RSS/Atom feed. The article remains the durable source record; the new assessment is derived data attached to it.

### Existing identity and source fields used

| Field | Storage | Constraint / use |
|---|---|---|
| `Id` | `articles.id` | Existing primary key. |
| `Title` | `articles.title` | Existing nullable text; assessment tolerates missing title. |
| `Summary` | `articles.summary` | Existing nullable text; assessment uses bounded RSS text only. |
| `Link` | `articles.link` | Existing unique article URL. |
| `PublishedDate` | `articles.published_date` | Existing nullable UTC-normalized date; absent/invalid date yields unknown freshness. |
| `Source` | `articles.source` | Existing display name; not a reliable foreign key to a feed after renames/duplicate names. |
| `Category` | `articles.category` | Existing classifier output; one context signal, not a score by itself. |
| `KeywordsFound` | `articles.keywords_found` | Existing JSON list retained for compatibility; the new explanation is not reconstructed from current keyword weights. |
| `IsPinned` | `articles.is_pinned` | Existing user state; rescore does not change it. |
| `StoryGroup` | `articles.story_group` | Existing nullable grouping field; populate for conservative cross-feed event grouping without deleting group members. Group IDs are lowercase 64-character hexadecimal hashes; null means ungrouped. |

### Scoring fields

| Field (`Entity.field`) | Column | Type / required | Constraints and meaning |
|---|---|---|---|
| `Article.Score` | `score` | Existing nullable numeric | Effective score, 0–100. After assessment it is `min(100, ScoreBase + ManualScoreBoost)`. Existing queries can keep reading this field while receiving the new method's result. |
| `Article.ScoreBase` | `score_base` | Nullable numeric | Automated contextual score, 0–100, before a manual boost. Null only when assessment is unavailable. |
| `Article.ManualScoreBoost` | `manual_score_boost` | Integer, required | Default 0; range 0–100. Existing +15 action increments this separately; the effective score remains capped at 100. |
| `Article.LegacyScore` | `legacy_score` | Nullable numeric | Range 0–100. On first rescore, captures the prior effective `score` verbatim. It is historical reference only; it is not interpreted as a known boost. |
| `Article.ScoreStatus` | `score_status` | Text, required | `legacy`, `scored`, `uncertain`, or `unscored`. Migration default is `legacy`; new/updated articles use the other states. |
| `Article.ScoreMethodVersion` | `score_method_version` | Nullable integer | Positive version when scored; version 2 is the first contextual method. Used to identify rows requiring rescore. |
| `Article.ScoreAssessedAt` | `score_assessed_at` | Nullable UTC datetime | Time the current score assessment was calculated. |
| `Article.ScoreDetailsJson` | `score_details_json` | Nullable JSON text | Maximum 16 KiB. Bounded component values, source tier and normalized publisher-host snapshots, confidence label, evidence reasons, and method metadata. No complete article body or raw provider error is stored here. |

`LOW`, `WATCH`, `HIGH`, and `CRITICAL` are derived from the effective `Score` and are not independently persisted:

| Band | Score |
|---|---:|
| `low` | 0–39 |
| `watch` | 40–49 |
| `high` | 50–79 |
| `critical` | 80–100 |

For `unscored` or `legacy` rows before the rescore command completes, no new-method band is asserted. Unscored and uncertain articles remain retrievable in triage, but an uncertain article cannot independently raise a CIS level or be presented as high-confidence evidence; it needs corroboration or a separate exact advisory/asset match. `ScoreDetailsJson` factors are limited to the defined factor set; each evidence snippet is at most 256 characters and no more than 10 snippets are retained per assessment.

### Historical boost treatment

The current database stores only the effective score; it does not identify whether or how often a user boosted it. The rescore operation copies that value to `LegacyScore`, does not infer a `ManualScoreBoost`, and does not erase the old value. Future boosts are stored in `ManualScoreBoost` and appear as a distinct factor in score details.

## 2. RSS Feed Source (`FeedSource` / `feed_sources`)

The existing feed catalog. Existing fields remain: `Id`, unique HTTP(S) `Url` (maximum 2,048 characters), `Name` (maximum 256 characters), and nullable `IsActive`.

| Field (`Entity.field`) | Column | Type / required | Constraints and meaning |
|---|---|---|---|
| `FeedSource.ReliabilityTier` | `reliability_tier` | Text, required | Enum `unknown`, `low`, `medium`, `high`; migration and new feed default `unknown`. Unknown is neutral, not low reliability. |

The existing administrator-only RSS CSV import/export adds an optional `reliability_tier` column. Existing `url,name` files remain valid. When an existing URL is imported without a tier, its current tier is preserved; a new URL defaults to `unknown`; an explicit `unknown` resets it. Imports remain bounded to 5,000 rows and use the existing URL/name validation.

The tier and normalized publisher host used by an assessment are copied into `Article.ScoreDetailsJson`; changing a feed's tier does not silently rewrite completed article assessments. A deliberate rescore recalculates the tier for articles that can be safely associated with the feed. Historical articles without a reliable feed identity use `unknown`.

## 3. Threat Source Sync State (`ThreatSourceSyncState` / `threat_source_sync_state`)

One latest status row per active RSS feed and fixed CISA/crime source. Regional hazard feeds continue using their existing source-status records and freshness rules.

| Field (`Entity.field`) | Column | Type / required | Constraint / meaning |
|---|---|---|---|
| `ThreatSourceSyncState.SourceKey` | `source_key` | Text, required | Unique, maximum 128 characters. RSS uses a stable feed ID key; CISA and crime use fixed keys. |
| `ThreatSourceSyncState.SourceKind` | `source_kind` | Text, required | Enum `rss_feed`, `cisa_kev`, or `crime`. |
| `ThreatSourceSyncState.LastAttemptAt` | `last_attempt_at` | UTC datetime, required | Last completed or failed poll attempt. |
| `ThreatSourceSyncState.LastSuccessAt` | `last_success_at` | Nullable UTC datetime | Last successful parse/persistence. |
| `ThreatSourceSyncState.LastFailureKind` | `last_failure_kind` | Nullable text | Bounded enum such as `timeout`, `transport`, `http`, `parse`, or `provider`; no raw response body or secret-bearing message. |
| `ThreatSourceSyncState.LastHttpStatus` | `last_http_status` | Nullable integer | HTTP status 100–599 when known. |
| `ThreatSourceSyncState.LastDurationMs` | `last_duration_ms` | Nullable integer | Non-negative elapsed milliseconds. |
| `ThreatSourceSyncState.ItemsSeen` | `items_seen` | Nullable integer | Non-negative parsed entry count before de-duplication; zero means a successful empty poll when `LastSuccessAt` advances. |
| `ThreatSourceSyncState.ItemsAdded` | `items_added` | Nullable integer | Non-negative newly persisted article/CVE/incident count. |

The derived status is `current`, `empty`, `degraded`, `stale`, `error`, `disabled`, or `unknown`. A fresh successful poll with items is `current`; a fresh successful poll with zero items is `empty`, not missing data. A recent last-success remains usable after a failed attempt but is reported as `degraded`; the related risk assessment is partial until a later success. Once the last-success age exceeds twice the configured job interval it is `stale`. No prior success after a failed first poll is `error`; no state row is `unknown`. An inactive RSS feed is `disabled` and is not required evidence. No raw RSS payload, URL credentials, or stack trace is persisted.

## 4. Internal Risk Snapshot (`InternalRiskSnapshot` / `internal_risk_snapshots`)

The existing snapshot retains its timestamp, score, level, counts, asset data, and scoring mode.

| Field (`Entity.field`) | Column | Type / required | Constraint / meaning |
|---|---|---|---|
| `InternalRiskSnapshot.ScoringDetailsJson` | `scoring_details_json` | Nullable JSON text | Maximum 16 KiB. Captures applied automatic/manual/hybrid mode, criticality/lethality inputs, countermeasures/offsets, source freshness and article method version used for that snapshot. No secrets or full source text. |

Snapshot status is derived at read time. A snapshot is stale after twice the configured `internal_risk` interval; if the job is disabled or has no usable interval, the fallback stale age is 24 hours. An absent snapshot is `unavailable`, not a zero-risk snapshot.

## 5. CIS Risk Assessment (computed value, not a new table)

`CisRiskAssessment` is the shared calculation result passed to dashboard/brief projections. It is not a second persisted source of truth.

| Field | Constraint / meaning |
|---|---|
| `Scope` | `global_cyber`, `global_physical`, `global`, `internal`, or `unified`. |
| `Score` | Integer −8..+8. |
| `Level` | One of `GREEN`, `BLUE`, `YELLOW`, `ORANGE`, `RED`; exact boundaries below. |
| `Status` | `complete`, `partial`, or `unavailable`. |
| `AsOf` | UTC timestamp for the assessment. |
| `Evidence` | Bounded references to scored event groups, KEVs, hazards, crime, or exact asset correlations; no full source document. |
| `Components` | Global contains Cyber and Physical `C`, `L`, score, level, and input counts; Internal contains automatic/effective `C` and `L`, percent of assets at risk, and qualifying/critical event counts; Unified contains Global/Internal scores, levels, and statuses. Nested `C`/`L` values are integers 1–5. |
| `Adjustments` | Active scoring mode, `S`/`N` countermeasures, applicable manual overrides, and domain offset; `S`/`N` and override values are 1–5, and the applied values are displayed. |

| Level | Score range |
|---|---:|
| `GREEN` | −8..−5 |
| `BLUE` | −4..−2 |
| `YELLOW` | −1..2 |
| `ORANGE` | 3..5 |
| `RED` | 6..8 |

Global overall score is the greater of Global cyber and Global physical. Unified score is the greater of Global overall and Internal. If one component is unavailable or stale, the available score/level remains visible and the aggregate status is `partial`; no missing component is represented as zero risk. If all required components are unavailable, status is `unavailable` and no level is asserted.

The component thresholds, automatic/manual/hybrid calculation, −8..+8 clamp, and level mapping are defined by the canonical CIS Scoring Policy in `spec.md`; this data model describes the values carried by that assessment and does not define a second formula.

## Relationships and ownership

- `FeedSource` supplies a reliability tier to each newly assessed article; the tier snapshot is part of `Article.ScoreDetailsJson` because `Article.Source` is only a display name.
- `ThreatSourceSyncState` is keyed by the feed/source identity and supplies freshness to Global and Internal assessments. Existing regional status records remain the canonical status for regional feeds.
- `Article` carries its score assessment and story-group key. `InternalRiskSnapshot` carries the exact score inputs used for its result. Global/Unified assessments are computed from current inputs and embedded deterministically into the saved brief.
- Every modified article remains traceable to its original link/source/date. The rescore operation changes only derived score fields and `StoryGroup`; it does not remove article or source rows.
