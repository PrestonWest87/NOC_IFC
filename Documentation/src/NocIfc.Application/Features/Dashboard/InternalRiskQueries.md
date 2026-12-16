# `InternalRiskQueries`

**Source:** [`src/NocIfc.Application/Features/Dashboard/InternalRiskQueries.cs`](../../../../../src/NocIfc.Application/Features/Dashboard/InternalRiskQueries.cs)

## Purpose

Reads the latest saved internal-risk snapshot and bounded historical score points.

## Contract

`GetLatestAsync` passes the latest snapshot through and derives `complete`, `partial`, or `unavailable` from its persisted assessment and freshness. A snapshot older than twice the configured Internal Risk interval is partial; an absent snapshot is unavailable, not zero risk. `GetHistoryAsync` accepts only 1–365 days and converts the lookback to a UTC cutoff before querying `IInternalRiskStore`.
