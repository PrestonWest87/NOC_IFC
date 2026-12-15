# `IAssetInventoryStore`

**Source:** [`src/NocIfc.Application/Abstractions/Settings/IAssetInventoryStore.cs`](../../../../../src/NocIfc.Application/Abstractions/Settings/IAssetInventoryStore.cs)

## Purpose

Persistence port for administrator replacement imports and exports of software and hardware asset inventories.

## Contract

The two `Replace*AssetsAsync` operations replace their respective inventory from validated command input. `GetSoftwareNamesAsync` and `GetHardwareAssetsAsync` read them back for export; hardware rows are keyed by the importable column names. CSV parsing, row bounds, and audit attribution are handled above the store.
