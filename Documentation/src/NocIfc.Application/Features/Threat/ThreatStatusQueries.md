# `ThreatStatusQueries`

**Source:** [`src/NocIfc.Application/Features/Threat/ThreatStatusQueries.cs`](../../../../../src/NocIfc.Application/Features/Threat/ThreatStatusQueries.cs)

## Purpose

Validates cloud/crime lookbacks and maps stored public Microsoft 365 incidents into service-level status.

## Bounds and M365 status

Cloud outage lookback must be 1–90 days. The query cleans returned titles and descriptions to plain text with [`FeedText`](FeedText.md), including rows stored as raw feed HTML.

Crime lookback must be 1–168 hours. Distance must be finite and at least 0.1 miles.

M365 feed staleness comes from the registry-managed cloud job interval: `max(25, 3×interval+5)` minutes. The query maps Microsoft 365 status codes to display labels. It labels `available` as "Available" because the Admin Center RSS feed uses it for resolved items.

Each known service receives one of these labels: incident, no-active-incident, unknown, stale, degraded, or disabled. No matching incident does not mean the service's health has been verified.
