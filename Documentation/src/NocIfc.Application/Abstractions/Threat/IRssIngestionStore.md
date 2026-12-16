# `IRssIngestionStore`

**Source:** [`src/NocIfc.Application/Abstractions/Threat/IRssIngestionStore.cs`](../../../../../src/NocIfc.Application/Abstractions/Threat/IRssIngestionStore.cs)

## Purpose

Persistence port for recent article links, scored RSS candidate batches, and non-destructive story grouping.

## Contract

`GetRecentLinksAsync` supports seven-day link filtering; `InsertArticlesAsync` returns rows newly inserted; `AssignStoryGroupsAsync` links shared-CVE or qualifying same-category/title events without deleting rows. The SQLite implementation uses a transaction per inserted candidate batch.
