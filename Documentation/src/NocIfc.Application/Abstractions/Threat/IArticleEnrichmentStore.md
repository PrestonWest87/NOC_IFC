# `IArticleEnrichmentStore`

**Source:** [`src/NocIfc.Application/Abstractions/Threat/IArticleEnrichmentStore.cs`](../../../../../src/NocIfc.Application/Abstractions/Threat/IArticleEnrichmentStore.cs)

## Purpose

Claims pending article enrichment work and persists its success/failure outcome.

## Contract

`ClaimPendingAsync` returns at most the requested number of article IDs/links. `SaveEnrichedAsync` stores bounded full text and enrichment time; `SaveFailureAsync` records a failure for retry/diagnostics. Fetch safety and attempt policy are coordinated by `ArticleEnrichmentCommands`.
