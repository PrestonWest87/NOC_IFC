# `AiopsRcaAnalysisQueries`

**Source:** [`src/NocIfc.Application/Features/AIOps/AiopsRcaAnalysisQueries.cs`](../../../../../src/NocIfc.Application/Features/AIOps/AiopsRcaAnalysisQueries.cs)

## Purpose

Composes scoped dashboard inputs and persistence context, then invokes the RCA analysis engine.

## Access and lookback behavior

`AnalyzeAsync` uses the caller's site-scoped alerts/events/locations and loads 60 days of context. Chronic insights are included only for administrators or users granted every current site type. `AnalyzeSitrepAsync` returns `null` unless the caller has all-site access, uses global inputs, loads the 60-day trigger history (so the sitrep can show per-site repeat history), and disables fleet correlations in the output.
