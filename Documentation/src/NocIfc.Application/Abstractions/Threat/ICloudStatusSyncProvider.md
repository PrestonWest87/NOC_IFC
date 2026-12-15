# `ICloudStatusSyncProvider`

**Source:** [`src/NocIfc.Application/Abstractions/Threat/ICloudStatusSyncProvider.cs`](../../../../../src/NocIfc.Application/Abstractions/Threat/ICloudStatusSyncProvider.cs)

## Purpose

Provider boundary for scheduled/manual cloud-status feed synchronization.

## Contract

`SyncAsync` returns added/resolved/filtered counts and failed provider names. Feed polling, status parsing, last-good persistence, and Microsoft 365 freshness are implemented by the cloud sync command/client/store.
