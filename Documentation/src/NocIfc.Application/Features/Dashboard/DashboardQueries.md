# `DashboardQueries`

**Source:** [`src/NocIfc.Application/Features/Dashboard/DashboardQueries.cs`](../../../../../src/NocIfc.Application/Features/Dashboard/DashboardQueries.cs)

## Purpose

Provides bounded operational dashboard reads and permission-filtered saved brief values.

## Queries and bounds

Metrics use the preceding 24 hours. `RecordMetricSampleAsync` (the `dashboard_metric_history` job) reads those metrics and stores them in the current UTC hour's history row, which keeps the hour's peak; the source tables have short retention, so trend history only exists going forward. `GetMetricHistoryAsync(hours)` accepts 1–720 hours (`ArgumentOutOfRangeException` otherwise) and returns oldest first; hazards accept limits 1–100; threat trends accept 1–90 days. `GetBriefsAsync` returns each brief/time key only when the user has its corresponding tab grant or is an administrator. Known legacy Internal Risk failure notices are returned as null, not as successful brief content. Returned brief text is emoji-stripped while preserving nulls, so old saved dashboard prose displays cleanly without rewriting persisted values.

## Failure-content filtering

`IsInternalRiskBriefFailureNotice` rejects empty content, known incomplete/skeleton/failure markers, and upstream batch-failure wording. Internal Brief generation calls this same predicate before saving.
