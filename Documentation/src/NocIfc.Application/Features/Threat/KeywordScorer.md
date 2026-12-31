# `KeywordScorer`

**Source:** [`src/NocIfc.Application/Features/Threat/KeywordScorer.cs`](../../../../../src/NocIfc.Application/Features/Threat/KeywordScorer.cs)

## Purpose

Deterministically scores article text against configured keyword weights. RSS ingestion uses this result as one input to `ArticleScorer`; a keyword sum alone no longer determines an article's priority band.

## Algorithm

The scorer lowercases text and keywords invariantly. Each keyword contributes its weight once when it appears as a whole word.

A match may end with `s`, `es`, `ed`, or `ing`; for example, `exploit` matches `exploited`. The match cannot touch another letter or digit on either side. As a result, `ai` and `rce` do not match inside `said` or `source`. Empty keywords never match.

The scorer caches each compiled regex in a process-wide `ConcurrentDictionary`. It returns matched normalized words as reasons and caps the total at 100.

Changing a configured weight affects new assessments only. Historical scores change only through the explicit Migrator rescore operation.
