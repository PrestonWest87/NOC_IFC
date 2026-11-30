# `ThreatStatusQueries`

**Source:** [`src/NocIfc.Application/Features/Threat/ThreatStatusQueries.cs`](../../../../../src/NocIfc.Application/Features/Threat/ThreatStatusQueries.cs)

## Purpose

Validates cloud/crime lookbacks and maps stored public Microsoft 365 incidents into service-level status.

## Bounds and M365 status

Cloud outage lookback is 1–90 days; crime lookback is 1–168 hours and distance must be finite and at least 0.1 miles. M365 feed staleness is derived from the registry-managed cloud job interval (`max(25, 3×interval+5)` minutes). Each known service is labeled incident, no-active-incident, unknown, stale, degraded, or disabled; no matching incident is not asserted as verified operational health.
