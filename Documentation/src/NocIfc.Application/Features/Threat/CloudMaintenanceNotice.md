# `CloudMaintenanceNotice`

**Source:** [`src/NocIfc.Application/Features/Threat/CloudMaintenanceNotice.cs`](../../../../../src/NocIfc.Application/Features/Threat/CloudMaintenanceNotice.cs)

## Purpose

Tells provider maintenance notices apart from incidents and reads their window, so maintenance is listed on Cloud services without counting as an outage.

## Behavior

`Parse(title, description, nowUtc)` returns `(IsMaintenance, StartUtc, EndUtc)`. It reads the window formats the status feeds use, converting the stated zone (UTC/GMT and US zones) to UTC:

- `From 2027-01-14 21:00 UTC to 2027-01-15 01:00 UTC` (Cisco titles)
- `on 2026-12-16 between 08:00 and 12:00 UTC` (Cloudflare)
- `Start: Friday, December 11, 2026, 19:00 UTC Complete: …` (Webex)
- `THIS IS A SCHEDULED EVENT Dec 11 , 22:00 PST - Dec 12 , 04:00 PST` (Statuspage; year and end date optional). Without a year, a date more than 180 days past is read as next year; an end time earlier than the start ends the next day.

A readable window, or the words "maintenance", "scheduled event", or "planned work", mark the notice as maintenance. An unreadable window leaves maintenance with no window.

`Status(entry, nowUtc)` returns null for incidents, `Completed` when resolved or the window has ended, `InProgress` when the window has started (or, without a window, the text says "in progress"), and `Planned` otherwise.

## Callers

- [`CloudStatusSyncClient`](../../../NocIfc.Infrastructure/Integrations/Threat/CloudStatusSyncClient.md) classifies every provider except Microsoft 365.
- `CloudOutageResponse` returns `maintenance_status` on `GET /threat/cloud-outages`.
