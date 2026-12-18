# Feature Specification: Consistent CIS and RSS Article Scoring

**Feature Branch**: `dev-cis`

**Created**: 2026-12-10

**Status**: Draft

**Input**: User description: "we need to update and enhance the calculation of cis level for global, internal and unified brief. we also need to overhaul the scoring of rss feed articles and hoe that is done."

## User Scenarios & Testing *(mandatory)*

### User Story 1 - Trustworthy CIS levels across briefs (Priority: P1)

As a NOC analyst or leader, I need the Global, Internal, and Unified briefs to report consistent, evidence-based CIS scores and levels so I can compare external threats with exposure to our own assets and make decisions without reconciling conflicting ratings.

**Why this priority**: These briefs support executive awareness and operational prioritization; an inconsistent or unsupported level can lead to either missed action or unnecessary escalation.

**Independent Test**: Provide a reference set of external-threat and internal-asset scenarios, generate each brief, and compare its displayed score, level, domain evidence, and combined Unified level with the approved reference results.

**Acceptance Scenarios**:

1. **Given** current Global and Internal assessments, **When** an operator generates any of the three briefs, **Then** the brief shows the score and named CIS level for each applicable domain and matches the corresponding dashboard assessment.
2. **Given** Global cyber and physical evidence and an active scoring mode or override, **When** the Global assessment is generated, **Then** it shows the principal evidence and identifies any adjustment that materially affected each result.
3. **Given** external threat reporting with and without a relevant monitored-asset match, **When** the Internal assessment is generated, **Then** only the relevant asset match contributes to internal exposure and any known product/version applicability is stated.
4. **Given** a CIS score at a published level boundary, **When** an operator reviews the assessment, **Then** exactly one level applies and the assessment identifies the documented inputs and contributions.
5. **Given** Global and Internal assessments at different levels, **When** the Unified brief is generated, **Then** it shows both component assessments and an overall level that is not less severe than the higher component level.
6. **Given** a required evidence source is missing, stale, or unavailable, **When** a brief is generated, **Then** it identifies the incomplete input and does not present missing evidence as proof of low risk.
7. **Given** the same evidence and scoring settings, **When** a brief is generated again, **Then** its numeric score and named level remain consistent, even if the supporting narrative is worded differently.
8. **Given** the narrative suggests a different level than the calculated assessment, **When** the brief is presented, **Then** the displayed score and level remain authoritative and the contradictory narrative is corrected or withheld.
9. **Given** scoring or brief generation fails, **When** the operator views the saved brief, **Then** the last successful brief remains available and is not replaced by incomplete results.

---

### User Story 2 - Relevant, explainable RSS triage (Priority: P1)

As an analyst reviewing RSS intelligence, I need article scores to reflect contextual relevance and operational impact, with a clear explanation, so high-priority items surface ahead of articles that only happen to contain matching words.

**Why this priority**: RSS article scores feed triage and risk analysis; weak relevance signals can obscure actionable reporting and distort the Global, Internal, and Unified posture.

**Independent Test**: Score a reviewed sample containing actionable infrastructure threats, unrelated uses of security terms, low-impact reporting, and duplicate coverage; verify priority ordering, score bands, and explanations against analyst-approved results.

**Acceptance Scenarios**:

1. **Given** an actionable article about a relevant threat, **When** it is scored, **Then** its priority reflects the threat's relevance, severity, evidence strength, freshness, and likely operational impact.
2. **Given** an article that only mentions a security or infrastructure term in an unrelated context, **When** it is scored, **Then** that mention alone does not place the article in a high-priority band.
3. **Given** an article score falls on a published priority-band boundary, **When** an analyst opens triage, **Then** it is assigned exactly one band and the band agrees with the documented boundary.
4. **Given** a scored article, **When** an analyst opens its details, **Then** the analyst can see the principal factors and evidence that explain the score.
5. **Given** scoring is unavailable or the article lacks enough information for a confident assessment, **When** a feed is processed, **Then** the article remains available for triage with its scoring limitation made clear; an uncertain article without corroboration or an exact advisory/asset match does not independently raise a CIS level.
6. **Given** an article already has a pin or user-applied score boost, **When** scoring is updated, **Then** those user actions remain intact and the final score stays within the supported range.
7. **Given** the same CVE appears in multiple feeds, or same-category articles have at least 90% normalized-title similarity within 24 hours, **When** they contribute to risk analysis, **Then** the group counts as one event and corroboration is credited only to distinct publishers.
8. **Given** an article is used in RSS triage and risk analysis, **When** it contributes to any of the three briefs, **Then** the same assessment and priority band are used everywhere.
9. **Given** retained articles are being re-scored and the process is interrupted, **When** it is resumed, **Then** article content, source, publication date, category, and pins remain intact; each completed article has a new score assessment or an explicit unscored/uncertain state, and unfinished items can be retried.
10. **Given** a retained article has no reliable link to its original feed or its prior score may include an unrecorded boost, **When** it is re-scored, **Then** the prior effective score remains available as a legacy value, source quality is `unknown`, and no historic boost amount or source tier is inferred.

### Edge Cases

- An article has a title but no summary or full text, or its publication time is absent or invalid.
- A source is stale, unavailable, or produces only duplicate/syndicated coverage of an existing event.
- The article contains both serious and mitigating or contradictory evidence.
- An external threat is severe but has no credible match to any monitored internal asset.
- Global or Internal evidence is missing while the other domain has a valid assessment.
- A score or manual boost is at either end of its supported range.
- An article's wording matches a threat term but the article is a correction, historical reference, opinion, or otherwise not evidence of a current event.

## Requirements *(mandatory)*

### Functional Requirements

- **FR-001**: The Global, Internal, and Unified briefs MUST present numeric CIS scores and named levels derived from the same assessments used by their corresponding risk views.
- **FR-002**: The CIS scoring policy MUST follow the component rules below and document its evidence inputs, component contributions, level boundaries, and missing-data behavior. Each CIS score MUST map to exactly one of the existing five levels: GREEN, BLUE, YELLOW, ORANGE, or RED.
- **FR-003**: The Global assessment MUST distinguish cyber and physical posture, show the principal evidence supporting each, and identify any active scoring mode or operator override that materially affects the result. It MUST count each independently grouped event once.
- **FR-004**: The Internal assessment MUST distinguish external reporting from asset-specific exposure. A normal article match requires a `scored` article in WATCH/HIGH/CRITICAL, a strong cyber indicator (or at least two weak indicators), and a vendor/product match to monitored inventory. Vulnerability applicability MUST be specific to the affected product and version when that information is available. An `uncertain` article MUST NOT independently increase the Internal score without corroboration from a distinct publisher or a separate exact advisory/asset match.
- **FR-005**: The Unified brief MUST show Global and Internal component scores and levels separately. Its combined level MUST be no less severe than the most severe available component level; a missing or stale component MUST be marked incomplete rather than treated as low risk.
- **FR-006**: Generated narrative MUST NOT contradict or replace a calculated CIS score or level. An incomplete scoring or brief-generation run MUST NOT replace the last successful saved brief.
- **FR-007**: RSS articles MUST receive a score within the existing 0–100 range and exactly one named priority band with documented, non-overlapping boundaries: `low` 0–39, `watch` 40–49, `high` 50–79, and `critical` 80–100. The UI may capitalize these display labels. The score MUST reflect contextual NOC/critical-infrastructure relevance, severity and operational impact, evidence strength, source quality, and freshness.
- **FR-008**: A keyword or phrase match by itself MUST NOT be sufficient to assign a high-priority article score; the scoring must distinguish relevant evidence from unrelated, negated, historical, or corrective mentions.
- **FR-009**: Each article score MUST have an operator-readable explanation identifying its principal contributing signals and supporting evidence.
- **FR-010**: RSS triage, Global and Internal scoring, and all three briefs MUST use the same article assessment and priority bands. Articles with the same CVE MUST share one event group; without a shared identifier, same-category articles with at least 90% normalized-title similarity within 24 hours MUST share one event group. Group members MUST NOT be deleted, and only distinct publishers may add corroboration.
- **FR-011**: Articles retained at rollout MUST be brought onto the new scoring method so operators are not comparing old and new scores as if they were equivalent. Before each article's first new-method score is applied, the exact prior effective score MUST be preserved once as a legacy value. Rescoring MUST preserve article content, source, publication date, category, pin state, and new manual boosts, and MUST write the new automated score, effective score, status, method version, assessment time, and bounded explanation; historical source quality MUST be `unknown` when the source cannot be reliably mapped. If historic boost provenance cannot be recovered, it MUST be marked unknown rather than inferred. Failures MUST be reported and retryable.
- **FR-012**: Failure or low confidence in article scoring MUST NOT prevent otherwise accepted feed articles from being available to operators. Such articles MUST be visibly identified as unscored or uncertain and MUST NOT be promoted as high-confidence risk evidence. An uncertain article MUST NOT independently raise a CIS level unless there is corroboration from a distinct publisher or a separate exact advisory/asset match.
- **FR-013**: Existing user controls for pinning and manually boosting article scores MUST continue to work, and the final article score MUST remain within 0–100.

### CIS Scoring Policy

The Global, Internal, and Unified assessments use the same CIS score range. Criticality (`C`), lethality (`L`), system countermeasures (`S`), and network countermeasures (`N`) are integers from 1 to 5. Automatic mode uses the component rules below; manual mode uses the configured `C` and `L` overrides; hybrid mode uses the automatic values plus the configured domain offset. The Global offset is added independently to Cyber and Physical scores; the Internal offset applies only to Internal. `S` and `N` default to 3 and remain bounded to 1–5. The domain score is `C + L - S - N`, plus the hybrid offset when applicable, clamped to −8..+8.

| Global component | Value | Rule |
|---|---:|---|
| Cyber Criticality (`C`) | 5 | At least one distinct `high`/`critical` event group identifies a utility, OT/SCADA, or critical-infrastructure target, or an active KEV affects such a target. |
| Cyber Criticality (`C`) | 4 | An ICS/OT advisory, APT campaign, or ransomware campaign is present and no `C=5` rule applies. |
| Cyber Criticality (`C`) | 3 | More than three distinct `high`/`critical` cyber event groups are present and no higher rule applies. |
| Cyber Criticality (`C`) | 2 | Otherwise. |
| Cyber Lethality (`L`) | 5 | At least one active CISA Known Exploited Vulnerability or confirmed active exploitation is present. |
| Cyber Lethality (`L`) | 4 | More than 10 current CVEs are reported and no `L=5` rule applies. |
| Cyber Lethality (`L`) | 3 | One to 10 current CVEs are reported and no higher rule applies. |
| Cyber Lethality (`L`) | 2 | More than five distinct `high`/`critical` cyber event groups are present and no higher rule applies. |
| Cyber Lethality (`L`) | 1 | Otherwise. |
| Physical Criticality (`C`) | 5 | At least three distinct `high`/`critical` physical event groups or at least eight active weather warnings are present. |
| Physical Criticality (`C`) | 4 | At least one distinct `high`/`critical` physical event group or four to seven active weather warnings are present, and no `C=5` rule applies. |
| Physical Criticality (`C`) | 3 | At least one `watch`-band physical event group is present and no higher rule applies. |
| Physical Criticality (`C`) | 2 | Otherwise. |
| Physical Lethality (`L`) | 5 | At least five person-crime incidents or at least 10 property-crime incidents are present. |
| Physical Lethality (`L`) | 4 | At least three person-crime incidents or at least six property-crime incidents are present, and no `L=5` rule applies. |
| Physical Lethality (`L`) | 3 | At least one person-crime incident or at least three property-crime incidents are present, and no higher rule applies. |
| Physical Lethality (`L`) | 2 | At least five qualifying crimes are present and no higher rule applies. |
| Physical Lethality (`L`) | 1 | Otherwise. |

| Internal automatic component | Value | Rule |
|---|---:|---|
| Criticality (`C`) | 5 / 4 / 3 / 2 / 1 | Calculate the percentage of monitored assets with at least one qualifying, distinct article/KEV match: greater than 30% → 5; greater than 20% → 4; greater than 10% → 3; greater than 5% → 2; 5% or less → 1. No usable asset inventory means partial/unavailable, not zero exposure. |
| Lethality (`L`) | 5 / 4 / 3 / 2 / 1 | Count distinct critical event groups matched to assets: more than 10 → 5; more than 5 → 4; at least 1 → 3; otherwise, more than 10 total qualifying groups → 2; else 1. An exact KEV/product match is critical. |

For article-derived evidence, Global Cyber uses `high`/`critical` event groups; Global Physical may use a `watch` group for `C=3` and uses `high`/`critical` groups for higher values. Internal asset correlation may use `watch` and higher only with a strong cyber signal and a relevant asset/product match. When a product version is known, the match must be version-specific. An `uncertain` article cannot independently increase any CIS component; it is eligible only with corroboration from a distinct publisher or a separate exact advisory/asset match. A duplicate group counts once, and corroboration does not multiply the event count.

Global Overall score is the greater of Global Cyber and Global Physical. Unified score is the greater of Global Overall and Internal. Scores map to GREEN −8..−5, BLUE −4..−2, YELLOW −1..2, ORANGE 3..5, and RED 6..8. Disabled inputs are not required; healthy-empty inputs are complete; missing, stale, or unavailable required inputs make the assessment partial, and missing evidence is never treated as zero risk.

### Key Entities *(include if feature involves data)*

- **CIS Risk Assessment**: A domain-specific score and named level, with its supporting evidence, freshness, and applicable operator adjustments.
- **RSS Article Assessment**: An article's 0–100 priority score, explanation, confidence or completeness, and assessment time.
- **Risk Evidence**: A dated external report, vulnerability, physical signal, or asset-specific correlation that contributes to an assessment.

## Success Criteria *(mandatory)*

### Measurable Outcomes

- **SC-001**: In at least 30 representative Global, Internal, and Unified scenarios covering every CIS component threshold, scoring mode, and level boundary, 100% of displayed numeric scores and levels match the approved assessment results; no Unified level understates the most severe available component.
- **SC-002**: In a reviewed sample of at least 100 RSS articles, at least 90% fall in the analyst-approved priority band, while no more than 5% of unrelated or context-only articles are placed in the highest-priority band.
- **SC-003**: Analysts can identify the main reason and supporting evidence for at least 95% of scored articles in two interactions or fewer.
- **SC-004**: 100% of articles accepted from a feed remain available for triage when scoring is unavailable; each is either scored or explicitly marked unscored/uncertain.
- **SC-005**: After rollout, every retained article has either a new-method score or a visible scoring limitation, with zero loss of article content, pins, new manual boosts, or prior effective score values.
- **SC-006**: With unchanged evidence and settings, repeated CIS calculations produce the same score and level in 100% of verification scenarios.

## Assumptions

- The current five CIS level names and score range of −8 to +8 remain in place; RSS article scores remain on a 0–100 scale to preserve operator familiarity and current triage behavior.
- Global article/CVE evidence uses the current 24-hour window. Internal OSINT article correlation uses the current 30-day window, while Internal KEV matching uses the current bounded KEV catalog. Source freshness state is reported separately from article age.
- Unified posture uses the more severe of the available Global and Internal levels as its overall level, while retaining both component results for context.
- Global posture represents external situational awareness; Internal posture represents evidence correlated to monitored assets and does not, by itself, assert a confirmed compromise.
- Existing authorized scoring modes, overrides, article pins, and manual score boosts remain supported. A manual boost is shown separately but remains part of the effective 0–100 score used by current score-based consumers.
- Feed reliability tiers remain `unknown`, `low`, `medium`, or `high`; `unknown` is neutral until a feed is reviewed.
- Articles in the active retention set are re-scored as part of the rollout. Content outside the existing retention set is not restored solely for this change.
- The pre-rollout database does not record boost amounts separately. The prior effective score is preserved as a legacy value; exact historic boost provenance is not reconstructed. New boosts are recorded separately.
- The scope is limited to existing RSS articles, risk views, and their Global, Internal, and Unified briefs; new feed sources and unrelated risk domains are out of scope.
