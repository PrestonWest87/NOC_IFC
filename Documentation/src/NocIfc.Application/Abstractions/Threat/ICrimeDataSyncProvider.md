# `ICrimeDataSyncProvider`

**Source:** [`src/NocIfc.Application/Abstractions/Threat/ICrimeDataSyncProvider.cs`](../../../../../src/NocIfc.Application/Abstractions/Threat/ICrimeDataSyncProvider.cs)

## Purpose

Provider boundary for nearby Little Rock CAD synchronization and perimeter alert delivery.

## Contract

`SyncAsync` returns inserted incident and dispatched-alert counts. API/Worker use the same `CrimeDataSyncCommands`; data fetching, geocoding, retention, dedupe, and email delivery are owned by the command/provider/store implementations.
