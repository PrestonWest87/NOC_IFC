# `IRegionalWildfireProvider`

**Source:** [`src/NocIfc.Application/Abstractions/Regional/IRegionalWildfireProvider.cs`](../../../../../src/NocIfc.Application/Abstractions/Regional/IRegionalWildfireProvider.cs)

## Purpose

Provider boundary for the active wildfire snapshot consumed by regional queries and synchronization.

## Contract

`GetActiveWildfiresJsonAsync` returns the provider JSON or throws provider/transport errors for the caller to handle. Cache, last-good fallback, public-address policy, and geospatial filtering are implemented by the infrastructure client and regional application queries.
