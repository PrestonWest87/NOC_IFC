# `ExecutiveIntelQueries`

**Source:** [`src/NocIfc.Application/Features/Dashboard/ExecutiveIntelQueries.cs`](../../../../../src/NocIfc.Application/Features/Dashboard/ExecutiveIntelQueries.cs)

## Purpose

Calculates Global Risk executive intelligence from the preceding 24 hours of persisted threat, KEV, crime, warning, and score-history data.

## Calculation flow

Cyber/physical candidate lists use shared article bands, are category-filtered and de-duplicated, and use one event key per CVE/story group. Uncertain articles qualify only with distinct-publisher corroboration or an exact active-KEV match. Title/source text is classified for utility relevance, APT/ransomware, ICS advisories, crime category, and Arkansas context. The query combines article/KEV/crime/weather evidence with RSS/CISA/crime/regional freshness, applies canonical C/L/S/N rules with auto/manual/hybrid settings, and returns separate Cyber, Physical, and Overall `CisRiskAssessment` values. Required missing/stale sources mark an assessment partial; healthy-empty sources remain complete. The Global Risk evidence log summarizes source health by source type instead of listing every RSS feed; assessment evidence uses the same grouping so article evidence is not crowded out. Manual-mode automatic indicators are explicitly marked as informational and not applied to the configured overrides. Physical and cyber brief lines include assessment status, signed severity and level on the −8 to +8 scale, and the `CisLine` equation, including the hybrid offset when one applies. Daily numeric scores are persisted for the UTC date. `GetForReportingAsync` uses compatibility inputs of zero warnings and no crimes; recent article reads remain bounded.
