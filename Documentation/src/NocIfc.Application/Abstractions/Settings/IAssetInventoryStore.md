# `IAssetInventoryStore`

**Source:** [`src/NocIfc.Application/Abstractions/Settings/IAssetInventoryStore.cs`](../../../../../src/NocIfc.Application/Abstractions/Settings/IAssetInventoryStore.cs)

## Purpose

Persistence port for administrator replacement imports of software and hardware asset inventories.

## Contract

The two `Replace*AssetsAsync` operations replace their respective inventory from validated command input. CSV parsing, row bounds, and audit attribution are handled above the store.
