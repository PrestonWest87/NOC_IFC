# `InternalRiskQueries`

**Source:** [`src/NocIfc.Application/Features/Dashboard/InternalRiskQueries.cs`](../../../../../src/NocIfc.Application/Features/Dashboard/InternalRiskQueries.cs)

## Purpose

Reads the latest saved internal-risk snapshot and bounded historical score points.

## Contract

`GetLatestAsync` passes through the latest snapshot (which may be null). `GetHistoryAsync` accepts only 1–365 days and converts the lookback to a UTC cutoff before querying `IInternalRiskStore`.
