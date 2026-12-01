# `ArticleEnrichmentCommands`

**Source:** [`src/NocIfc.Application/Features/Threat/ArticleEnrichmentCommands.cs`](../../../../../src/NocIfc.Application/Features/Threat/ArticleEnrichmentCommands.cs)

## Purpose

Claims pending high-score article enrichment and stores extracted full text or failure state.

## Bounds and concurrency

Batch limit is 1–100; two fetches run concurrently. Empty extraction is recorded as a retryable failure. Successful content is truncated to 200,000 characters. Caller cancellation attempts to record an interruption before rethrowing; other exceptions are stored per article and do not stop sibling work.
