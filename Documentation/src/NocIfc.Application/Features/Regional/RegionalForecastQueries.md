# `RegionalForecastQueries`

**Source:** [`src/NocIfc.Application/Features/Regional/RegionalForecastQueries.cs`](../../../../../src/NocIfc.Application/Features/Regional/RegionalForecastQueries.cs)

## Purpose

Validates a requested WGS84 coordinate, calls the NWS forecast provider, and parses the returned forecast-period JSON.

## Behavior

`GetAsync` validates that a requested latitude/longitude is finite and within −90..90 / −180..180, calls the provider, and parses the period array. A provider `null` becomes a `null` query result; invalid coordinate ranges throw `ArgumentOutOfRangeException`.

`GetOutlookAsync` accepts the caller-authorized monitored locations and builds a seven-day multi-site response without persisting forecast data. Each site row includes its site type for authorized type-level reporting. It deduplicates exact coordinate pairs, limits process-wide concurrent NWS lookups to six, and maps at most 14 day/night periods per site into bounded fields (including condition text, precipitation probability, temperature, and wind). Missing/invalid coordinates, malformed or empty provider responses, and per-site request failures are represented as that site's status; a failure does not discard other site forecasts. Caller cancellation still propagates. The response includes coverage counts and an overall `ok`, `partial`, `unavailable`, `no_coordinates`, or `no_locations` status.

The route supplies only locations returned for the authenticated user's site-type access. Network, User-Agent, redirect, provider-cache, and response-byte handling belong to `NwsForecastClient`.
