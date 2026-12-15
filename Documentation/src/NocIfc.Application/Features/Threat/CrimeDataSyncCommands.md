# `CrimeDataSyncCommands`

**Source:** [`src/NocIfc.Application/Features/Threat/CrimeDataSyncCommands.cs`](../../../../../src/NocIfc.Application/Features/Threat/CrimeDataSyncCommands.cs)

## Purpose

Application use case for scheduled/manual crime-feed synchronization.

## Contract

`ExecuteAsync` delegates to `ICrimeDataSyncProvider` and returns inserted-incident and alert-dispatch counts. The infrastructure provider owns bounded CAD/ArcGIS requests, normalization, dedupe, retention, and sender integration.
