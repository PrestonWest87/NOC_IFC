# `ISchedulerSettingsStore`

**Source:** [`src/NocIfc.Application/Abstractions/Settings/ISchedulerSettingsStore.cs`](../../../../../src/NocIfc.Application/Abstractions/Settings/ISchedulerSettingsStore.cs)

## Purpose

Persists registry-managed scheduler overrides and revision state shared by API and Worker processes.

## Contract

`GetAsync` returns stored job overrides plus current/applied revisions. `SaveAsync` writes one already-validated schedule with actor metadata and advances the revision. `MarkAppliedAsync` acknowledges that the Worker loaded a revision; it does not execute jobs.
