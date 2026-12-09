# `NocIfc.Infrastructure/Integrations/Weather/NwsForecastClient.cs`

**Source:** [`src/NocIfc.Infrastructure/Integrations/Weather/NwsForecastClient.cs`](../../../../../src/NocIfc.Infrastructure/Integrations/Weather/NwsForecastClient.cs)

## Types and contract

`NwsForecastConfiguration` carries the identifying NWS User-Agent and optional bootstrap-admin contact address. `NwsForecastClient.GetForecastPeriodsJsonAsync(latitude, longitude, cancellationToken)` returns the `properties.periods` JSON text for a point forecast or `null` when the service or response is unusable.

## Fetch sequence and endpoint validation

The client requests `https://api.weather.gov/points/{lat},{lon}`, reads the returned forecast URL, then fetches the forecast. The second URL is accepted only when it is HTTPS on the exact `api.weather.gov` host, has no user-info/query/fragment, and begins `/gridpoints/`; this prevents an upstream response from redirecting the client to an arbitrary host. Both requests ask for `application/geo+json` and send the configured User-Agent, adding the admin email only if not already present.

Both JSON responses are bounded to 4 MiB by declared and streamed size. The forecasts' `properties.periods` must be an array; the raw array JSON is returned without lossy DTO conversion. Non-success HTTP status, invalid provider data, and request/JSON exceptions return `null` and log the lookup failure without including facility coordinates; caller cancellation propagates.

## Process-local cache

Cache keys use round-trip invariant representations of the exact latitude/longitude pair. Successful forecasts are cached for one hour; failed lookups are not cached so a transient NWS error can recover on the next poll. The cache is lock-protected and capped at 128 entries; when inserting a new key at capacity it removes the oldest-created entry. There is no stale-data fallback or per-coordinate TTL setting. [`RegionalForecastQueries`](../../../NocIfc.Application/Features/Regional/RegionalForecastQueries.md) owns coordinate validation, endpoint permissions, and API response formatting.
