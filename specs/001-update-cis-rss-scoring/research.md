# Research: Consistent CIS and RSS Article Scoring

**Branch**: `dev-cis`
**Date**: 2026-12-10
**Spec**: [spec.md](spec.md)

## Current behavior and constraints

- RSS article score is currently the sum of configured keyword weights matched once by substring in title plus summary, capped at 100. Full-content enrichment does not rescore an article. The local article classifier and Keep/Dismiss training were retired.
- Existing consumers use several raw cutoffs: enrichment and Internal matching start at 40, live/Global article candidates at 50, and critical article handling at 80. The `is_bubbled` flag uses 45. Article color tones use 40/60/80. The new policy must centralize these meanings and migrate each consumer deliberately.
- The article `score` is directly overwritten by the manual Boost action. The database has no original score, boost amount, boost history, or per-article boost audit record. Historical boost provenance cannot be reconstructed reliably.
- Global risk calculates separate cyber and physical scores and maps them to GREEN/BLUE/YELLOW/ORANGE/RED. Internal risk uses a separate rule set over article/KEV-to-asset matches. Unified brief currently receives only Global and Internal level strings, not a deterministic combined score. Global brief does not receive a CIS assessment; the Internal brief gives score/level to generated prose but does not deterministically render it.
- RSS, CISA, and crime currently have no durable per-source last-success state. A valid empty feed, all-duplicate feed, and failed poll can appear similarly. Regional weather feeds already have source-specific freshness state and thresholds, which should be reused rather than replaced.
- `story_group` exists but active RSS ingestion does not populate it. Current exact-link and bounded fuzzy-title de-duplication can remove duplicates but does not establish one cross-feed event for risk aggregation.
- Global physical criticality contains an unreachable branch, and several brief map/reduce paths can continue with partial batches instead of rejecting an incomplete synthesis. Both need regression coverage while CIS values become authoritative.
- Existing Internal brief fixtures contain values such as `75/HIGH` and `50/ORANGE`, which do not use the production CIS −8..+8 scale. The fixture contracts must be corrected to production values rather than preserved as another scoring convention.
- Current maintenance and API reference text describes full rescoring or scorer reload behavior that is not available in the active runtime. The feature must update those source-aligned references when the new operation ships.

## Decision 1: Deterministic contextual scoring is authoritative

**Decision**: Implement a versioned local scorer. Keep weighted keywords as one relevance signal and combine them with contextual domain, CVE/KEV, severity, local asset/product applicability, evidence quality, feed reliability, and publication freshness. Score the RSS text already available (title and summary) and structured source data; do not add full-page fetching or remote model calls to ingestion.

**Rationale**: Fixed input/configuration yields repeatable results and explanations. Scoring remains available during provider outages and does not add latency, cost, data exposure, or prompt-injection risk. The repository has no representative local classifier labels, and its previous classifier was retired.

**Alternatives considered**:

- **LLM-authoritative scoring**: rejected for this release because provider/model variability, latency, cost, and untrusted RSS text would make scoring dependent on an optional external integration. It can be reconsidered as non-authoritative enrichment only if a later measured need justifies it.
- **Trained classifier**: deferred until a representative, adjudicated article-label set exists and demonstrates a gain over transparent rules. A model score must not be presented as a probability without calibration.
- **Current keyword-only sum**: rejected because substring matches and keyword count alone do not measure context, applicability, severity, source reliability, or freshness.

## Decision 2: Separate score dimensions, confidence, and source reliability

**Decision**: The assessment explanation keeps relevance, severity/local impact, evidence confidence, source quality, freshness, and any manual adjustment distinct. Confidence is `high`, `medium`, `low`, or `unknown`, not a probability. Feed reliability is a separate `unknown`, `low`, `medium`, or `high` profile. `unknown` contributes no positive or negative adjustment. An uncertain article remains visible in triage but cannot independently raise a CIS level without corroboration or a separate exact advisory/asset match.

**Rationale**: A reliable publisher and a well-supported claim are different judgments. A severe report without a credible match to local assets should not be described as internal exposure. A feed with no publication time or an unknown reliability tier should not silently be treated as either trustworthy or untrustworthy.

**Alternatives considered**:

- Treating confidence as severity or multiplying all dimensions into one unexplained confidence percentage was rejected.
- Inferring publisher quality from article wording or URL suffixes was rejected. Existing administrator-only RSS CSV management is the smallest place to curate a feed-level tier.

## Decision 3: Keep score scales and define bands around existing cutoffs

**Decision**: Preserve article scores at 0–100 and CIS scores at −8..+8. Use article band identifiers `low` 0–39, `watch` 40–49, `high` 50–79, `critical` 80–100 (the UI may capitalize them). Keep the existing CIS level mapping: GREEN −8..−5, BLUE −4..−2, YELLOW −1..2, ORANGE 3..5, RED 6..8.

**Rationale**: The article bands establish one unambiguous owner for current 40/50/80 eligibility behavior while preserving the established scales and named CIS levels. The score bands are not probability claims. Their component weights must be calibrated against the spec's reviewed sample before release.

**Alternatives considered**:

- Introducing new score ranges or unrelated color names was rejected because it would break existing dashboard, triage, and report expectations without user value.
- Keeping independent cutoffs in each consumer was rejected because it caused inconsistent promotion into Global, Internal, enrichment, and cleanup paths.

## Decision 4: Keep operator boost explicit; preserve legacy score values without inferring history

**Decision**: Store future manual boosts separately from the automated score, show both in the explanation, and preserve the existing capped effective-score behavior for existing consumers. Before historical rescoring, copy the exact pre-rescore effective score into `legacy_score`; do not infer a historic boost amount from the score difference. New article scores and new boosts can then be independently recomputed without losing the prior score value.

**Rationale**: A manually applied boost currently changes the value consumed by all risk thresholds. Keeping it as an explicit factor avoids silently changing current operator behavior. The old database cannot show whether a score was boosted, by how much, or how often; guessing could either erase a real action or preserve a false one. Retaining the old effective score verbatim is the safest recoverable state.

**Alternatives considered**:

- Treating every old score as unboosted was rejected because it would discard the prior effective value.
- Guessing boost amount from the new-vs-old score difference was rejected because changed keyword weights and the old cap at 100 make that inference invalid.
- Skipping historical rescoring was rejected because old and new methods would remain mixed indefinitely.
- Making boosts display-only for CIS was considered but deferred; it would change the current effect of the authorized Boost action and is not required by the spec.

## Decision 5: Use a conservative event group for cross-feed corroboration

**Decision**: Populate the existing `story_group` with a stable event identifier. Group articles sharing an exact CVE identifier; without an identifier, group only same-category articles published within 24 hours whose normalized titles meet a 90% `TitleRatio`. `TitleRatio` is the current bounded character LCS ratio `200 * LCS / (titleLength1 + titleLength2)` after trim/lowercase; titles over 128 characters group only when exactly equal. Do not delete group members. Count one event for risk/severity totals; only distinct normalized publisher hosts may add corroboration evidence.

**Rationale**: A syndicated event should not multiply the Global/Unified posture. Keeping every article preserves provenance and individual article actions. The conservative match avoids broad topic-level grouping and bounds the fuzzy comparison work.

**Alternatives considered**:

- Reusing exact-link or same-domain duplicate deletion was rejected because it does not group cross-domain syndication and can destroy source provenance.
- Treating every URL as independent was rejected because a single event can appear in many feeds.
- Broad LLM event clustering was rejected for repeatability and dependency reasons.

## Decision 6: Persist source freshness and distinguish a healthy empty poll

**Decision**: Add one latest-status record for each RSS feed and fixed CISA/crime source. Record attempt/success time, safe failure category/HTTP status, item count before de-duplication, added count, and duration. Derive `current`, `empty`, `degraded`, `stale`, `error`, `disabled`, or `unknown` at query time. A stale boundary is twice the relevant configured Worker schedule; existing regional-source freshness rules remain authoritative.

**Rationale**: Publication timestamps do not prove that a feed was recently polled. `items_seen=0` after a successful poll means healthy-empty, while no successful poll or an expired last-success time means unavailable/stale. One row per source is enough for the current risk completeness decision; a history table is not required.

**Alternatives considered**:

- Inferring feed health from number of new articles was rejected because all-duplicate and empty feeds can be healthy.
- Replacing regional freshness logic with a global threshold was rejected because it already has source-specific behavior.
- Storing raw provider response/error text was rejected because it is unbounded and can expose sensitive details; persist a bounded safe error category instead.

## Decision 7: Share CIS values and keep generated prose non-authoritative

**Decision**: Treat the spec's CIS Scoring Policy table as canonical for automatic Global Cyber, Global Physical, and Internal C/L values, countermeasure subtraction, mode overrides/offsets, clamping, and level mapping. Reuse one score-to-level mapper. Global exposes cyber, physical, and overall results; Internal exposes an asset-correlation result; Unified score is the greater numeric Global/Internal result and its level uses the same mapper. If a required input is stale/unavailable, retain available component values but mark the assessment partial; an empty successful source is not missing evidence. Add deterministic CIS blocks to each relevant brief; keep narrative generation for explanation only.

**Rationale**: The max rule follows the existing conservative Global cyber/physical roll-up and prevents a severe domain from being averaged down. It is explainable and needs no new configuration. Deterministic labels prevent generated wording from contradicting risk calculations.

**Alternatives considered**:

- Averaging Global and Internal scores was rejected because a low component could mask a higher-risk domain.
- Allowing the brief model to create the authoritative score/level was rejected because it is not reproducible and is not a suitable source of truth.
- Converting missing sources to zero risk was rejected because absence of data is not evidence of safety.

## Decision 8: Controlled, resumable rescore

**Decision**: Add an offline `NocIfc.Migrator rescore-articles` command with dry-run and explicit apply/maintenance confirmation. It requires a verified pre-run backup, runs while API/Worker/Webhook writers are stopped, processes at most 100 rows per transaction, updates score method version as its checkpoint, and reports processed/uncertain/failed counts. Re-running processes only unfinished or older-version records.

**Rationale**: Historical score changes affect article ordering, enrichment/IOC gates, Internal and Global inputs, and retention. A resumable maintenance operation is auditable and avoids a large startup transaction or concurrent score/boost writes.

**Alternatives considered**:

- Running a full-table rescore in an EF migration was rejected because domain scoring logic does not belong in schema migration code and would block schema adoption.
- Starting an implicit Worker job on every deployment was rejected because it would obscure runtime cost and overlap with feeds/boosts.
- A new public API route was rejected because this is a one-time maintenance action and no new permission catalog is needed.

## Calibration and verification

- Prepare at least 100 analyst-reviewed article examples spanning feeds, categories, time ranges, score bands, low-relevance false positives, vulnerabilities, physical threats, and syndicated story groups. Keep distinct labels for relevance, severity, evidence confidence, and source tier; double-label a subset and adjudicate disagreements.
- Prepare at least 30 CIS scenarios with expected Global cyber/physical, Internal, and Unified results; cover every C/L table threshold, automatic/manual/hybrid mode, countermeasure/offset behavior, score-level boundary, asset-inventory absence, and missing/stale/healthy-empty source state.
- Tune the deterministic factor weights against those examples; freeze the accepted table as method version 2. The release gate is ≥90% article band agreement and ≤5% unrelated/context-only examples in CRITICAL, plus exact CIS fixture agreement.
- Verify repeatability with the same input/settings, source outage isolation, no article loss, and preservation of pin/boost/legacy score fields.

## Research references

- OASIS, [STIX 2.1](https://docs.oasis-open.org/cti/stix/v2.1/stix-v2.1.html): confidence describes confidence in the correctness of data, not severity.
- FIRST CTI Curriculum, [Source Evaluation](https://www.first.org/global/sigs/cti/curriculum/source-evaluation): source reliability should be evaluated separately from an individual claim.
- OWASP, [LLM01: Prompt Injection](https://genai.owasp.org/llmrisk/llm01-prompt-injection/): reason to keep untrusted RSS prose out of an authoritative LLM scoring path.
- NIST, [AI RMF Measure](https://airc.nist.gov/airmf-resources/playbook/measure): use representative evaluation sets and deployment-context metrics if a learned scorer is considered later.
