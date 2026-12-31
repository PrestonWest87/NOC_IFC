# `IRestoreMaintenanceControl`

**Source:** [`src/NocIfc.Application/Abstractions/BackupRestore/IRestoreMaintenanceControl.cs`](../../../../../src/NocIfc.Application/Abstractions/BackupRestore/IRestoreMaintenanceControl.cs)

## Purpose

Coordinates restore maintenance across API requests, background writers, Worker jobs, WebSockets, and the Webhook host.

## Contract

The port exposes:

- request and writer begin/end counters;
- active restore state;
- the separate `BeginMaintenance` write fence;
- progress lifecycle methods;
- per-process status methods.

`GetProcessStatus` returns the current restore. `GetLatestProcessStatus` returns the latest heartbeat regardless of restore state; the status bar uses it.

`BeginRestore` records a preparing request while the service remains available. `BeginMaintenance` publishes the shared write gate immediately before quiescing. `TryBegin*` methods fail while maintenance is requested. Implementers must pair every successful begin with an end. `RestoreInProgressException` represents a rejected concurrent restore or maintenance transition.
