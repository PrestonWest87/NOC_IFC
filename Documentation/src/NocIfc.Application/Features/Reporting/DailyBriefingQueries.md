# `DailyBriefingQueries`

**Source:** [`src/NocIfc.Application/Features/Reporting/DailyBriefingQueries.cs`](../../../../../src/NocIfc.Application/Features/Reporting/DailyBriefingQueries.cs)

## Purpose

Read-only query adapter for the Daily Fusion archive.

## Contract

`GetAllAsync` returns the store's ordered `DailyBriefingEntry` list. HTTP pagination/order behavior is handled by the API/store contracts.
