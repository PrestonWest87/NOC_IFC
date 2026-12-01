# `ThreatHuntingData`

**Source:** [`src/NocIfc.Domain/Threat/ThreatHuntingData.cs`](../../../../src/NocIfc.Domain/Threat/ThreatHuntingData.cs)

## Purpose

Defines the domain records returned by IOC review and the paginated Elastic event cache.

## Contract

- `ExtractedIocEntry` links an indicator and context to its detection time and source article.
- `ElasticEventEntry` carries a normalized cached event; `LegacyId` is optional compatibility data.
- `PagedElasticEvents` carries page items and the result count, page number/size, and lookback hours.
