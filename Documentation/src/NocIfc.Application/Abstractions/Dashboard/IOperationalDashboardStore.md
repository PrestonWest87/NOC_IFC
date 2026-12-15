# `IOperationalDashboardStore`

**Source:** [`src/NocIfc.Application/Abstractions/Dashboard/IOperationalDashboardStore.cs`](../../../../../src/NocIfc.Application/Abstractions/Dashboard/IOperationalDashboardStore.cs)

## Purpose

Persistence port for the Global Dashboards overview and saved brief content.

## Contract

Metrics and trends accept explicit UTC windows. `RecordMetricSampleAsync` raises the stored hour's values where the new ones are higher (one row per UTC hour), and `GetMetricHistoryAsync` returns samples since a cutoff; hazard queries also accept a result limit. `GetBriefsAsync` returns all persisted brief snapshots. The three save methods update Unified, Global, and Internal brief text with their save timestamp and return whether the target row was updated.
