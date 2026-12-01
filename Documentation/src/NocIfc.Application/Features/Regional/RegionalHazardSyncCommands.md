# `RegionalHazardSyncCommands`

**Source:** [`src/NocIfc.Application/Features/Regional/RegionalHazardSyncCommands.cs`](../../../../../src/NocIfc.Application/Features/Regional/RegionalHazardSyncCommands.cs)

## Purpose

Runs both the frequent NWS alert sync and the slower regional hazard sync, then returns one combined status response.

## Result rules

NWS statuses `ok`, `not_modified`, `throttled`, and `backoff` are acceptable; the regional feed must report `ok`. Any other combination returns `Success=false` with per-feed details so the API can return an error without hiding which source failed.
