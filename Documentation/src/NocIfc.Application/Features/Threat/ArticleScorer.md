# `ArticleScorer`

**Source:** [`src/NocIfc.Application/Features/Threat/ArticleScorer.cs`](../../../../../src/NocIfc.Application/Features/Threat/ArticleScorer.cs)

## Purpose

Deterministically assesses bounded RSS title/summary text for NOC relevance, severity/local impact, evidence strength, feed reliability, and freshness. Method version 2 returns separate factors, confidence/status, publisher hosts, and a 0–100 automated score. `KeywordScorer` contributes one relevance signal; a keyword match alone cannot assign a high-priority score.

Titles are capped at 512 characters and summaries at 4,096 plain-text characters. Context-only, corrective, historical, or unsupported material is capped below HIGH and remains `uncertain`; absent usable text returns `unscored`. Priority bands are LOW 0–39, WATCH 40–49, HIGH 50–79, and CRITICAL 80–100. Confidence is a label, not a probability.

The method-version-2 factor weights are provisional until analysts review the synthetic corpus; see [`tasks.md`](../../../../../specs/001-update-cis-rss-scoring/tasks.md) for the calibration gate. No production article data is used for calibration.
