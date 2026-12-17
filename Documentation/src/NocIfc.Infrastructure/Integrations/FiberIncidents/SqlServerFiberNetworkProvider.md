# `SqlServerFiberNetworkProvider.cs`

**Source:** [`src/NocIfc.Infrastructure/Integrations/FiberIncidents/SqlServerFiberNetworkProvider.cs`](../../../../../src/NocIfc.Infrastructure/Integrations/FiberIncidents/SqlServerFiberNetworkProvider.cs)

Read-only `IFiberNetworkProvider` over the point and cable tables saved in Settings → Fiber network database. Every query is a parameterized `SELECT`; the source is never written.

## Mapping

- Points: only rows whose point-kind value is listed in `pointKindValues` (mapped to `SPLICE_POINT` or `HANDHOLE`) are drawn or routable. No subtype codes are hard-coded.
- Cables: `existingStatusValues` lists the status codes of built cables (default `["101"]`, the supplied domain's Existing). The optional `fields.enabled` column removes cables whose value is exactly `0`; NULL or non-numeric values count as enabled.

## Layer

`GetLayerAsync` reads viewport-intersecting points and cables (10,000 features, 20 MiB). Each cable has `inService` = existing status and not disabled; the map draws the rest as proposed/disabled.

## Route tracing

1. The two endpoints are looked up by display name (station ID) or feature ID (GlobalID, with or without braces), not by reading the whole point table.
2. In-service cables are read only inside a window around the endpoints, padded by at least their separation (2 km in WKID 26915, 0.02° in 4326). Any path leaving the window is at least twice the pad long, so once the shortest path *L* satisfies 1.1 × *L* < 2 × pad, no shorter path or near tie can lie outside it. Otherwise the window widens (four times at most) before one whole-table read. The 20,000-cable cap therefore applies to the window, not the table.
3. Cables connect only where their end coordinates are exactly equal. The shortest path by source-SRID length wins; `fiber_route_multiple_paths` is returned when the best path avoiding any one of its cables is within 10% (`AmbiguousRouteLengthRatio`).
4. Junction names come from mapped points read within the route's extent.
