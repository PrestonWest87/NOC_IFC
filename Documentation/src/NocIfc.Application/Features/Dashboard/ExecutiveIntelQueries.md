# `ExecutiveIntelQueries`

**Source:** [`src/NocIfc.Application/Features/Dashboard/ExecutiveIntelQueries.cs`](../../../../../src/NocIfc.Application/Features/Dashboard/ExecutiveIntelQueries.cs)

## Purpose

Calculates Global Risk executive intelligence from the preceding 24 hours of persisted threat, KEV, crime, warning, and score-history data.

## Calculation flow

Cyber/physical candidate lists are category-filtered and de-duplicated; title/source text is classified for utility relevance, APT/ransomware, ICS advisories, crime category, and Arkansas context. Automatic CIS criticality/lethality rules are combined with countermeasures and auto/manual/hybrid overrides, then mapped to a unified risk tier. The physical and cyber brief lines open with the signed severity and its level on the −8 to +8 scale, followed by the equation in words (`CisLine`), including the hybrid offset when one applies. Daily points are persisted for the UTC date. `GetForReportingAsync` uses the compatibility reporting inputs of zero warnings and no crimes; recent-scored article reads are limited to 1–300 and 1–168 hours. `GetRecentIntelArticlesAsync` reads up to 500 article rows for a 1–168-hour window without a score/status filter for evidence-based report generation.
