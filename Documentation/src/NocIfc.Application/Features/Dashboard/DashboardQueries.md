# `DashboardQueries`

**Source:** [`src/NocIfc.Application/Features/Dashboard/DashboardQueries.cs`](../../../../../src/NocIfc.Application/Features/Dashboard/DashboardQueries.cs)

## Purpose

Provides bounded operational dashboard reads and permission-filtered saved brief values.

## Queries and bounds

Metrics use the preceding 24 hours; hazards accept limits 1–100; threat trends accept 1–90 days (scores are kept 30 days); metric history accepts 1–168 hours (kept 7 days). `GetBriefsAsync` returns each brief/time key only when the user has its corresponding tab grant or is an administrator. Known legacy Internal Risk failure notices are returned as null, not as successful brief content.

## Failure-content filtering

`IsInternalRiskBriefFailureNotice` rejects empty content, known incomplete/skeleton/failure markers, and upstream batch-failure wording. Internal Brief generation calls this same predicate before saving.
