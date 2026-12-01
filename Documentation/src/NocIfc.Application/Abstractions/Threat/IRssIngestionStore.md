# `IRssIngestionStore`

**Source:** [`src/NocIfc.Application/Abstractions/Threat/IRssIngestionStore.cs`](../../../../../src/NocIfc.Application/Abstractions/Threat/IRssIngestionStore.cs)

## Purpose

Persistence port for recent article links, scored RSS candidate batches, and duplicate cleanup.

## Contract

`GetRecentLinksAsync` supports seven-day link filtering; `InsertArticlesAsync` returns rows newly inserted; `DeduplicateRecentArticlesAsync` applies recent-link and bounded fuzzy-title cleanup after ingestion. The SQLite implementation uses a transaction per inserted candidate batch.
