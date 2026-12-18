# `IExecutiveIntelStore`

**Source:** [`src/NocIfc.Application/Abstractions/Dashboard/IExecutiveIntelStore.cs`](../../../../../src/NocIfc.Application/Abstractions/Dashboard/IExecutiveIntelStore.cs)

## Purpose

Loads the bounded data inputs for Global Risk executive intelligence and persists its daily score.

## Contract

`GetInputsAsync` combines scoring settings, history, cyber/physical candidates, recent KEVs/crime, and active warning count for a time window. `GetRecentScoredArticlesAsync` returns the bounded HIGH/CRITICAL corpus; `GetRecentIntelArticlesAsync` returns a bounded, newest-first article corpus across score/status classes for Global Brief. `SaveDailyThreatScoreAsync` stores UTC date/points/baselines; the application query defines scoring and output formatting.
