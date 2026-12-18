# `IExecutiveIntelStore`

**Source:** [`src/NocIfc.Application/Abstractions/Dashboard/IExecutiveIntelStore.cs`](../../../../../src/NocIfc.Application/Abstractions/Dashboard/IExecutiveIntelStore.cs)

## Purpose

Loads the bounded data inputs for Global Risk executive intelligence and persists its daily score.

## Contract

`GetInputsAsync` combines scoring settings, history, cyber/physical candidates, recent KEVs/crime, and active warning count for a time window. `GetRecentScoredArticlesAsync` enforces a caller-supplied bound. `SaveDailyThreatScoreAsync` stores UTC date/points/baselines; the application query defines scoring and output formatting.
