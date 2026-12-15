# `RegionalWeatherPreferenceCommands`

**Source:** [`src/NocIfc.Application/Features/Regional/RegionalWeatherPreferenceCommands.cs`](../../../../../src/NocIfc.Application/Features/Regional/RegionalWeatherPreferenceCommands.cs)

## Purpose

Pass-through application use case for per-user NWS alert-type preferences.

## Contract

`GetAsync` and `ReplaceAsync` key the preference by authenticated username. Route authorization and alert-type validation are owned by the API/application boundary and persistence implementation, respectively.
