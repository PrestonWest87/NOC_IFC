# `ThreatHuntingQueries`

**Source:** [`src/NocIfc.Application/Features/Threat/ThreatHuntingQueries.cs`](../../../../../src/NocIfc.Application/Features/Threat/ThreatHuntingQueries.cs)

## Purpose

Shapes bounded IOC, article-search, OSINT-pivot, and Elastic-cache queries for Threat Hunting.

## Search and pivot rules

IOC lookback is 1–30 days and limit 1–1,000; Every indicator is grouped by type and case-insensitive value (newest first) with its distinct source articles; CVE rows without context read "Context unavailable." Search supports quoted phrases or comma/semicolon/space terms, rejects unbalanced quotes, bounds input to 500 characters, de-duplicates case-insensitively, and keeps at most 50 terms. External pivots are emitted only for validated hash/IP/domain/CVE/MITRE formats. Elastic paging bounds lookback to 1–168 hours and page size to 1–500.
