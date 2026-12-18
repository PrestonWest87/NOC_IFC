# `IThreatSourceSyncStore`

**Source:** [`src/NocIfc.Application/Abstractions/Threat/IThreatSourceSyncStore.cs`](../../../../../src/NocIfc.Application/Abstractions/Threat/IThreatSourceSyncStore.cs)

## Purpose

Persistence port for the latest RSS-feed, CISA KEV, and crime synchronization outcomes.

## Contract

`GetAsync` reads one stable source key, `GetAllAsync` returns all persisted states, and `UpsertAsync` replaces the latest attempt/success, bounded failure kind, HTTP status, duration, and item counters. Raw provider bodies, stack traces, and secrets are not stored.
