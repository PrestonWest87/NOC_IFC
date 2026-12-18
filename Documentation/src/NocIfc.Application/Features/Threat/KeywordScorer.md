# `KeywordScorer`

**Source:** [`src/NocIfc.Application/Features/Threat/KeywordScorer.cs`](../../../../../src/NocIfc.Application/Features/Threat/KeywordScorer.cs)

## Purpose

Deterministically scores article text against configured keyword weights.

## Algorithm

Text and keyword are lowercased invariantly; each keyword contributes its weight once when it occurs as a whole word. A match may carry a plain `s`, `es`, `ed`, or `ing` suffix (`exploit` matches `exploited`), but must not touch another letter or digit on either side, so short keywords such as `ai` or `rce` no longer match inside `said` or `source`. Empty keywords never match. Each keyword's compiled regex is cached in a process-wide `ConcurrentDictionary`. Matched normalized words are returned as reasons, and the sum is capped at 100.
