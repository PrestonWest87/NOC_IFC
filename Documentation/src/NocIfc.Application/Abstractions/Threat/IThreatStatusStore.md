# `IThreatStatusStore`

**Source:** [`src/NocIfc.Application/Abstractions/Threat/IThreatStatusStore.cs`](../../../../../src/NocIfc.Application/Abstractions/Threat/IThreatStatusStore.cs)

## Purpose

Read port for cloud incidents, nearby crime, and the Microsoft 365 status snapshot.

## Contract

Cloud reads accept active-only and update-window filters. Crime reads accept maximum distance and occurrence cutoff. Microsoft 365 status reads accept an update cutoff and return feed freshness plus active incidents; service-name/status mapping belongs to `ThreatStatusQueries`.
