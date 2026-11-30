# `IAiopsRcaAnalysisStore`

**Source:** [`src/NocIfc.Application/Abstractions/AIOps/IAiopsRcaAnalysisStore.cs`](../../../../../src/NocIfc.Application/Abstractions/AIOps/IAiopsRcaAnalysisStore.cs)

## Purpose

Supplies external-signal and optional historical-alert context for RCA analysis.

## Contract

`GetAnalysisContextAsync` receives current/cutoff UTC times and an `includeHistory` switch. The store returns cloud, weather, BGP, and historical-alert evidence; site scoping and correlation scoring are performed by the application engine/query.
