# `ThreatStatus`

**Source:** [`src/NocIfc.Domain/Threat/ThreatStatus.cs`](../../../../src/NocIfc.Domain/Threat/ThreatStatus.cs)

## Purpose

Groups provider-status, crime, and synchronization result contracts used by Threat Telemetry and background sync features.

## Contract

- `CloudOutageEntry` is a provider/service notice with resolution and update metadata, plus `IsMaintenance` and the optional `WindowStart`/`WindowEnd` of a planned maintenance notice (defaults: not maintenance, no window).
- `CrimeIncidentEntry` contains the normalized CAD incident, timestamp, proximity, severity, and coordinates.
- `Microsoft365FeedState`, `Microsoft365StatusSnapshot`, `Microsoft365ActiveIncident`, `Microsoft365ServiceStatus`, and `Microsoft365StatusReport` carry source freshness and service/incident projections.
- `CloudStatusSyncOutcome` and `CrimeDataSyncOutcome` report added/resolved/filtered records, failed providers, and dispatched alerts; they do not contain raw provider response bodies.
