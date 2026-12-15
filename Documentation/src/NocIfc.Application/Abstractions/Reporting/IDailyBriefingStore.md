# `IDailyBriefingStore`

**Source:** [`src/NocIfc.Application/Abstractions/Reporting/IDailyBriefingStore.cs`](../../../../../src/NocIfc.Application/Abstractions/Reporting/IDailyBriefingStore.cs)

## Purpose

Reads the Daily Fusion archive, gathers generation inputs, and saves the report for a Chicago-local report date.

## Contract

`GetGenerationInputsAsync` receives the prior-period UTC boundaries and current UTC time. `SaveAsync` stores content against the local report date with a UTC creation time; upsert/order behavior is implemented by the SQLite adapter.
