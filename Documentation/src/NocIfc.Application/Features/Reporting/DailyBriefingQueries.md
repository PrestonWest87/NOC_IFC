# `DailyBriefingQueries`

**Source:** [`src/NocIfc.Application/Features/Reporting/DailyBriefingQueries.cs`](../../../../../src/NocIfc.Application/Features/Reporting/DailyBriefingQueries.cs)

## Purpose

Read-only query adapter for the Daily Fusion archive.

## Contract

`GetAllAsync` preserves the store's report order and strips emojis from each returned content body. Legacy archive rows are cleaned on read only; this query does not rewrite persisted records. HTTP pagination/order behavior is handled by the API/store contracts.
