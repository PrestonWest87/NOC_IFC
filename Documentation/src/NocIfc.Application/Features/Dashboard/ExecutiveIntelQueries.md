# `ExecutiveIntelQueries`

**Source:** [`src/NocIfc.Application/Features/Dashboard/ExecutiveIntelQueries.cs`](../../../../../src/NocIfc.Application/Features/Dashboard/ExecutiveIntelQueries.cs)

## Purpose

Calculates Global Risk executive intelligence from the preceding 24 hours of persisted threat, KEV, crime, warning, and score-history data.

## Calculation flow

Cyber/physical candidate lists use shared article bands and one event key per CVE/story group. Uncertain articles qualify only with distinct-publisher corroboration or an exact active-KEV match. The query combines article/KEV/crime/weather evidence with RSS/CISA/crime/regional freshness, applies the canonical C/L/S/N rules and auto/manual/hybrid settings, and returns separate Cyber, Physical, and Overall `CisRiskAssessment` values. Required missing/stale sources mark the assessment partial; healthy-empty sources remain complete. The API exposes those exact assessments to Global Risk and Reporting. Daily numeric scores are persisted for the UTC date. `GetForReportingAsync` uses the compatibility reporting inputs of zero warnings and no crimes; recent article reads remain bounded.
