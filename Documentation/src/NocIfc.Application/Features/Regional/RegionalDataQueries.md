# `RegionalDataQueries`

**Source:** [`src/NocIfc.Application/Features/Regional/RegionalDataQueries.cs`](../../../../../src/NocIfc.Application/Features/Regional/RegionalDataQueries.cs)

## Purpose

Serves requested cached GeoJSON layers, active NWS event names, freshness metadata, and the weather/earthquake log projection.

## Layer and viewport flow

Only the seven core layers and fourteen detailed SPC probability/significant-event layers are accepted. `layers=summary` avoids geometry reads; absent `layers` preserves the original core-layer response. Detailed SPC geometry is opt-in by layer name, while freshness metadata is returned for every registered feed. `bbox` must be four finite WGS84 coordinates with west<east and south<north. Current CAP-effective NWS alerts are filtered before optional geometry clipping.

## Metadata and logs

Feed metadata reports last attempt/success, age, feature count, error/status/duration, retry time, and coverage; NWS becomes stale after three minutes and other feeds after fifteen. The alert log projects NWS warnings/watches and USGS earthquakes of magnitude at least 2.0, with Central-time earthquake formatting and severity labels.
