# `IExecutiveIntelStore`

**Source:** [`src/NocIfc.Application/Abstractions/Dashboard/IExecutiveIntelStore.cs`](../../../../../src/NocIfc.Application/Abstractions/Dashboard/IExecutiveIntelStore.cs)

## Purpose

Loads the bounded data inputs for Global Risk executive intelligence and persists its daily score.

## Contract

`GetInputsAsync` combines scoring settings, history, cyber/physical candidates, recent KEVs/crime, and active warning count for a time window. `GetRecentScoredArticlesAsync` returns a bounded score-filtered list for consumers that need scored articles. `GetRecentIntelArticlesAsync` returns a bounded recent article set without applying an application score/status filter, for evidence-oriented brief generation. `SaveDailyThreatScoreAsync` stores UTC date/points/baselines; the application query defines scoring and output formatting.
