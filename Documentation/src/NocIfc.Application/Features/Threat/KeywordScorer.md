# `KeywordScorer`

**Source:** [`src/NocIfc.Application/Features/Threat/KeywordScorer.cs`](../../../../../src/NocIfc.Application/Features/Threat/KeywordScorer.cs)

## Purpose

Deterministically scores article text against configured keyword weights. RSS ingestion uses this result as one input to `ArticleScorer`; a keyword sum alone no longer determines an article's priority band.

## Algorithm

Text and keyword are lowercased invariantly; each keyword contributes its weight once when it occurs as a whole word. A match may carry a plain `s`, `es`, `ed`, or `ing` suffix (`exploit` matches `exploited`), but must not touch another letter or digit on either side, so short keywords such as `ai` or `rce` do not match inside `said` or `source`. Empty keywords never match. Each compiled regex is cached in a process-wide `ConcurrentDictionary`. Matched normalized words are returned as reasons, and the sum is capped at 100. Updating a configured weight affects new assessments only; historical scores change only through the explicit Migrator rescore operation.
