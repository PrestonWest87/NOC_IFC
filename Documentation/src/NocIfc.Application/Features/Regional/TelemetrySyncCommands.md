# `TelemetrySyncCommands`

**Source:** [`src/NocIfc.Application/Features/Regional/TelemetrySyncCommands.cs`](../../../../../src/NocIfc.Application/Features/Regional/TelemetrySyncCommands.cs)

## Purpose

Application use case for the scheduled/manual telemetry sync.

## Contract

`ExecuteAsync` delegates to `ITelemetrySyncProvider` and returns power-row, BGP-anomaly, and IODA-row counts. Fetching, parsing, and persistence belong to the registered infrastructure provider/store; cancellation passes through unchanged.
