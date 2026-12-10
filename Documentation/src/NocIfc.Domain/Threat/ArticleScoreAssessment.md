# `ArticleScoreAssessment`

**Source:** [`src/NocIfc.Domain/Threat/ArticleScoreAssessment.cs`](../../../../../src/NocIfc.Domain/Threat/ArticleScoreAssessment.cs)

## Purpose

Shared article score/status/band/confidence/factor types used by ingestion, storage projections, API contracts, and risk consumers.

Bands are LOW 0–39, WATCH 40–49, HIGH 50–79, and CRITICAL 80–100. `legacy` and `unscored` do not assert a new-method band; `uncertain` remains visible but cannot independently raise CIS risk. `ArticleScoreFactor` separates a numeric signal/effect/reason from bounded evidence. `ArticleScoreDetails` snapshots confidence, source tier, method version, publisher hosts, and factors.
