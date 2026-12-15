# `IRegionalDataStore`

**Source:** [`src/NocIfc.Application/Abstractions/Regional/IRegionalDataStore.cs`](../../../../../src/NocIfc.Application/Abstractions/Regional/IRegionalDataStore.cs)

## Purpose

Read port for cached regional GeoJSON layers, feed-health metadata, and current NWS event types.

## Contract

Layer/status reads are restricted to requested feed names. Event reads receive `nowUtc` so expired CAP records can be excluded consistently; viewport/layer selection and response compilation are handled by `RegionalMapQueries`.
