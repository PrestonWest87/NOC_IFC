# `IRestoreMaintenanceControl`

**Source:** [`src/NocIfc.Application/Abstractions/BackupRestore/IRestoreMaintenanceControl.cs`](../../../../../src/NocIfc.Application/Abstractions/BackupRestore/IRestoreMaintenanceControl.cs)

## Purpose

Coordinates restore maintenance across API requests, background writers, Worker jobs, WebSockets, and the Webhook host.

## Contract

The port exposes request/writer begin/end counters, active restore state, progress lifecycle, and per-process status publication/query. `TryBegin*` methods fail while maintenance is requested; implementers must pair successful begins with ends. `RestoreInProgressException` represents a rejected operation during the maintenance window.
