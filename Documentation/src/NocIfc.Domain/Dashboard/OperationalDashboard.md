# `OperationalDashboard`

**Source:** [`src/NocIfc.Domain/Dashboard/OperationalDashboard.cs`](../../../../src/NocIfc.Domain/Dashboard/OperationalDashboard.cs)

## Purpose

Defines dashboard metrics, regional hazard projections, daily score rows, and persisted brief snapshots.

## Contract

`DashboardMetricSample(HourUtc, Metrics)` is the highest value each Operational metric reached in one UTC hour. Hazard records preserve CAP identifiers, effective/onset/expiry times, references, and coverage precision. `DashboardBriefSnapshot` carries rolling/global/internal/unified brief text and timestamps plus latest risk labels. Data access and filtering are performed by dashboard queries and stores.
