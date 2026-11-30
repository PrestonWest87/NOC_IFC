# `KeywordAnalysisQueries`

**Source:** [`src/NocIfc.Application/Features/Threat/KeywordAnalysisQueries.cs`](../../../../../src/NocIfc.Application/Features/Threat/KeywordAnalysisQueries.cs)

## Purpose

Validates bounds for Keyword Analysis read operations and runs batched recategorization.

## Query rules

Keyword-stat limits are 1–500; article limits are 1–100; matrix top-N is 1–100; bucket size is 1–100; text inputs have explicit length bounds; date windows are 0–3,650 days; timeline interval is `day` or `week`. Invalid sort names fall back to `trigger_count`.

## Recategorization

`KeywordAnalysisCommands` fetches article batches of 250 by increasing ID, categorizes title plus summary, and writes only changed categories. The result reports total scanned and changed rows.
