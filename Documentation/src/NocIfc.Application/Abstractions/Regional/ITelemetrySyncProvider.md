# `ITelemetrySyncProvider`

**Source:** [`src/NocIfc.Application/Abstractions/Regional/ITelemetrySyncProvider.cs`](../../../../../src/NocIfc.Application/Abstractions/Regional/ITelemetrySyncProvider.cs)

## Purpose

Provider boundary for the scheduled power/BGP/Internet-outage telemetry sync.

## Contract

`SyncAsync` returns row counts for power, BGP anomalies, and IODA data. `TelemetrySyncCommands` owns orchestration and persistence; the provider owns remote fetch/parsing and reports through the result record.
