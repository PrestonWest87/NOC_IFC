# `IRegionalPreferenceStore`

**Source:** [`src/NocIfc.Application/Abstractions/Regional/IRegionalPreferenceStore.cs`](../../../../../src/NocIfc.Application/Abstractions/Regional/IRegionalPreferenceStore.cs)

## Purpose

Persistence port for per-user NWS alert-type preferences.

## Contract

`GetWeatherPreferencesAsync` reads one username's saved types; `ReplaceWeatherPreferencesAsync` replaces that user's set. Authentication, normalization, allowed alert-type validation, and response defaults belong to `RegionalWeatherPreferenceCommands`.
