# `IRestoreMaintenanceControl`

**Source:** [`src/NocIfc.Application/Abstractions/BackupRestore/IRestoreMaintenanceControl.cs`](../../../../../src/NocIfc.Application/Abstractions/BackupRestore/IRestoreMaintenanceControl.cs)

## Purpose

Coordinates restore maintenance across API requests, background writers, Worker jobs, WebSockets, and the Webhook host.

## Contract

The port exposes request/writer begin/end counters, active restore state, a separate `BeginMaintenance` fence, progress lifecycle, and per-process status publication/query: `GetProcessStatus` for the current restore and `GetLatestProcessStatus` for the latest heartbeat regardless of restore state (used by the status bar). `BeginRestore` first records a preparing request while the service remains available; `BeginMaintenance` publishes the shared write gate immediately before quiescing. `TryBegin*` methods fail while maintenance is requested; implementers must pair successful begins with ends. `RestoreInProgressException` represents a rejected concurrent restore or maintenance transition.
