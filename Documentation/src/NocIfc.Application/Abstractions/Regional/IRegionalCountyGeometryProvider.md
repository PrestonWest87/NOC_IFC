# `IRegionalCountyGeometryProvider`

**Source:** [`src/NocIfc.Application/Abstractions/Regional/IRegionalCountyGeometryProvider.cs`](../../../../../src/NocIfc.Application/Abstractions/Regional/IRegionalCountyGeometryProvider.cs)

## Purpose

Supplies canonical county geometry for Arkansas and surrounding-state coverage calculations.

## Contract

`GetRegionalCounties` returns a dictionary keyed by county FIPS. Each entry includes county/state FIPS and parsed GeoJSON geometry; loading, projection, buffer generation, and source asset packaging belong to `ArkansasFireCoverage`.
