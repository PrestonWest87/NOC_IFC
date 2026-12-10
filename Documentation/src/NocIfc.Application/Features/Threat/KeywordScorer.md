# `KeywordScorer`

**Source:** [`src/NocIfc.Application/Features/Threat/KeywordScorer.cs`](../../../../../src/NocIfc.Application/Features/Threat/KeywordScorer.cs)

## Purpose

Deterministically scores article text against configured keyword weights. RSS ingestion uses this result as one input to `ArticleScorer`; a keyword sum alone no longer determines an article's priority band.

## Algorithm

Text and keyword are lowercased invariantly; each keyword contributes its weight once when its substring occurs. Matched normalized words are returned as reasons. The sum is capped at 100; this is substring matching rather than token-boundary matching. Updating a configured weight affects new assessments only; historical scores change only through the explicit Migrator rescore operation.
