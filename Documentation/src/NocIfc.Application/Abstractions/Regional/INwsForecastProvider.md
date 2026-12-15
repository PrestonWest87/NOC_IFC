# `INwsForecastProvider`

**Source:** [`src/NocIfc.Application/Abstractions/Regional/INwsForecastProvider.cs`](../../../../../src/NocIfc.Application/Abstractions/Regional/INwsForecastProvider.cs)

## Purpose

Provider boundary for NWS forecast periods at a coordinate.

## Contract

`GetForecastPeriodsJsonAsync` accepts latitude/longitude and returns forecast-period JSON or `null` when no forecast is available. Coordinate validation, station-point lookup, URL policy, timeout, and response bounds belong to `NwsForecastClient`/`RegionalForecastQueries`.
