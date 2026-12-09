# `AiopsRcaAnalysisEngine`

**Source:** [`src/NocIfc.Application/Features/AIOps/AiopsRcaAnalysisEngine.cs`](../../../../../src/NocIfc.Application/Features/AIOps/AiopsRcaAnalysisEngine.cs)

## Purpose

Performs deterministic patient-zero selection, per-site clustering, fleet-outage detection, root-cause scoring, and optional chronic insights.

## Analysis flow

1. Normalize explicit domain hints and compatibility aliases (`PRIMARY_INTERNET` becomes `INTERNET`); otherwise classify from node/device vocabulary and return `UNKNOWN_DOMAIN` when no rule matches.
2. Group alerts by site, decode selected raw-payload fields, collect loss/CPU/IP evidence, and rank a patient-zero dependency chain using domain tier, status/severity, and event time.
3. Identify provider fleet outages when at least five affected sites share a non-Unknown primary carrier and have Internet/comms alerts.
4. Score root cause from cascade, fleet, cloud outage, BGP, structural domain, weather, and native alert-level evidence; convert the highest alert level into P1–P6 base priority/SLA and cap root-cause score at 100.
5. When authorized, sum 60-day alert triggers (resolutions excluded, from `alert_trigger_daily`) into the top 15 offending nodes and top 10 site hotspots, keep every site total in `SiteTriggerCounts`, and add threshold-based forecasts (more than 5 triggers for the top node, more than 15 for the top site); otherwise `ChronicInsights` is null.

Malformed raw JSON is ignored as evidence. Site scope and the all-site chronic permission are determined by `AiopsRcaAnalysisQueries`, not this engine.
