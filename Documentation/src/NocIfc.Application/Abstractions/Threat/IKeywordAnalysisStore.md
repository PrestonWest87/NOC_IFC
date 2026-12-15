# `IKeywordAnalysisStore`

**Source:** [`src/NocIfc.Application/Abstractions/Threat/IKeywordAnalysisStore.cs`](../../../../../src/NocIfc.Application/Abstractions/Threat/IKeywordAnalysisStore.cs)

## Purpose

Query and controlled-update port for Keyword Analysis aggregates and article recategorization.

## Contract

The records in this file define overview, keyword statistics, category distribution/details, timeline, score buckets, matrix, occurrence/source counts, article projections, and recategorization batches. Store methods accept explicit sort/search/date/bucket/limit inputs; `KeywordAnalysisCommands` validates them and applies category updates.
