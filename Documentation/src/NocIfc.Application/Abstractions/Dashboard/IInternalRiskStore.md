# `IInternalRiskStore`

**Source:** [`src/NocIfc.Application/Abstractions/Dashboard/IInternalRiskStore.cs`](../../../../../src/NocIfc.Application/Abstractions/Dashboard/IInternalRiskStore.cs)

## Purpose

Persistence port for hardware/software inventory, the latest saved internal-risk snapshot, and score history.

## Contract

`GetAssetInventoryAsync` returns the deduplicated inventory projection. `GetLatestAsync` may return `null` before the first score. `GetHistoryAsync` uses a UTC lower bound. `SaveSnapshotAsync` persists a complete calculation result and its JSON asset payloads.
