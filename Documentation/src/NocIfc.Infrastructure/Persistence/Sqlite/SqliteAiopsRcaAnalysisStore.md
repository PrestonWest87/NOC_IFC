# `NocIfc.Infrastructure/Persistence/Sqlite/SqliteAiopsRcaAnalysisStore.cs`

**Source:** [`src/NocIfc.Infrastructure/Persistence/Sqlite/SqliteAiopsRcaAnalysisStore.cs`](../../../../../src/NocIfc.Infrastructure/Persistence/Sqlite/SqliteAiopsRcaAnalysisStore.cs)

## Analysis context

Implements `IAiopsRcaAnalysisStore.GetAnalysisContextAsync`. It projects providers with unresolved cloud incidents (planned maintenance excluded, so a scheduled window is not blamed as a root cause), active/effective/unexpired weather hazard type/location, unresolved BGP ASNs, and—only when `includeHistory` is true—SolarWinds history since `historyCutoffUtc` with node/device/site/raw-payload/status. The history flag avoids loading raw alert payloads for callers that do not need chronic correlation evidence.

Rows are read in stable ID order; this is a raw input adapter, not a correlation engine. `AiopsRcaAnalysisEngine` applies site coverage, time-window, patient-zero, provider, and chronic-pattern logic. There are no writes in this store.
