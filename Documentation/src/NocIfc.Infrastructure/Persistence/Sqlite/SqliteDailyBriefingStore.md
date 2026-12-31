# `NocIfc.Infrastructure/Persistence/Sqlite/SqliteDailyBriefingStore.cs`

**Source:** [`src/NocIfc.Infrastructure/Persistence/Sqlite/SqliteDailyBriefingStore.cs`](../../../../../src/NocIfc.Infrastructure/Persistence/Sqlite/SqliteDailyBriefingStore.cs)

## Archive and generation inputs

Implements `IDailyBriefingStore` over `daily_briefings`, articles, KEVs, regional hazards, and cloud outages. `GetAllAsync` orders archived reports by report date descending.

`GetGenerationInputsAsync(startUtc, endUtc, nowUtc)` uses a half-open date interval for event data. It excludes future-dated article, KEV, hazard, and cloud rows.

The query returns:

- up to 15 scored CRITICAL articles, ordered by score/time/ID;
- 20 CISA entries, ordered by date/CVE;
- 15 active, effective, unexpired hazards, ordered by severity/update/ID;
- 15 cloud rows, excluding planned-maintenance notices and ordered by update/ID.

This is a bounded, deterministic snapshot query. It does not call an LLM.

`SaveAsync(reportDateLocal, content, createdAtUtc)` upserts by `report_date`, replacing content and creation time for the same local report day. The caller supplies the relevant timezone conversion; this store preserves the date fields as wall-time text and does not infer a timezone. [`DailyFusionCommands`](../../../NocIfc.Application/Features/Reporting/DailyFusionCommands.md) calculates the prior Chicago calendar day and handles model/fallback behavior.
