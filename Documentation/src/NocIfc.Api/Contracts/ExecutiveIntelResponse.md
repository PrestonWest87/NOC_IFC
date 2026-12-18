# `NocIfc.Api/Contracts/ExecutiveIntelResponse.cs`

**Source:** [`src/NocIfc.Api/Contracts/ExecutiveIntelResponse.cs`](../../../../src/NocIfc.Api/Contracts/ExecutiveIntelResponse.cs)

## Executive intelligence projection

`ExecutiveIntelResponse` maps risk labels/scores/briefs, recent crime rows, raw cyber/physical article DTOs, evidence log, current points, baselines, scoring mode, applied override values, and the authoritative `cyber_assessment`, `physical_assessment`, and `overall_assessment`. Those nested assessments carry score/level/status, time, evidence, components, and adjustments. Raw articles use `ThreatArticleResponse.FromExecutive`, which adds utility/APT/ransomware classification flags as optional properties.

The contract contains evidence as well as derived scores for Global Risk/Reporting clients. Scoring and evidence selection are performed in `ExecutiveIntelQueries`; this file only adapts the result to stable snake_case JSON.
