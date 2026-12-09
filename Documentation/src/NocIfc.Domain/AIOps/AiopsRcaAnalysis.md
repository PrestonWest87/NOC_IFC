# `AiopsRcaAnalysis`

**Source:** [`src/NocIfc.Domain/AIOps/AiopsRcaAnalysis.cs`](../../../../src/NocIfc.Domain/AIOps/AiopsRcaAnalysis.cs)

## Purpose

Carries the evidence inputs and result graph for site-scoped AIOps root-cause analysis.

## Contract

`AiopsRcaAnalysisContext` groups active cloud/weather/BGP signals and `AiopsAlertTriggerCount` history (per node/site trigger totals, resolutions excluded). `AiopsChronicInsights` carries offending nodes, hotspots, forecasts, and every site's trigger total (`SiteTriggerCounts`). Dependency entries carry an alert, score, domain, node type, and severity; clusters hold site metadata, affected domains, dependency chain, averages, IPs, latest alert, and patient zero. The result combines site clusters, fleet outages, root causes, timeline events, chronic-insight authorization/data, and active external-signal counts.
