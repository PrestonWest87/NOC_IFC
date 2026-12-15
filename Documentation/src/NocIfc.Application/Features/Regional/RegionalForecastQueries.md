# `RegionalForecastQueries`

**Source:** [`src/NocIfc.Application/Features/Regional/RegionalForecastQueries.cs`](../../../../../src/NocIfc.Application/Features/Regional/RegionalForecastQueries.cs)

## Purpose

Validates a requested WGS84 coordinate, calls the NWS forecast provider, and parses the returned forecast-period JSON.

## Behavior

Latitude and longitude must be finite and within −90..90 and −180..180. A provider `null` becomes a `null` query result; invalid coordinate ranges throw `ArgumentOutOfRangeException`. Network, user-agent, redirect, and forecast response handling belong to `NwsForecastClient`.
