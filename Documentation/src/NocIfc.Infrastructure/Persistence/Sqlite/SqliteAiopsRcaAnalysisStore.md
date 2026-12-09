# `NocIfc.Infrastructure/Persistence/Sqlite/SqliteAiopsRcaAnalysisStore.cs`

**Source:** [`src/NocIfc.Infrastructure/Persistence/Sqlite/SqliteAiopsRcaAnalysisStore.cs`](../../../../../src/NocIfc.Infrastructure/Persistence/Sqlite/SqliteAiopsRcaAnalysisStore.cs)

## Analysis context

Implements `IAiopsRcaAnalysisStore.GetAnalysisContextAsync`. It projects unresolved cloud-provider names, active/effective/unexpired weather hazard type/location, unresolved BGP ASNs, and—only when `includeHistory` is true—alert trigger totals per node and site from `alert_trigger_daily` since the UTC day of `historyCutoffUtc`. Trigger counts outlive the 7-day resolved-alert retention and exclude resolutions, so chronic analysis counts every genuine issue in the window.

Totals are returned in first-seen row order; this is a raw input adapter, not a correlation engine. `AiopsRcaAnalysisEngine` applies site coverage, time-window, patient-zero, provider, and chronic-pattern logic. There are no writes in this store.
