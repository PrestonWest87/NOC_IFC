# `NocIfc.Infrastructure/Persistence/Sqlite/SqliteExecutiveIntelStore.cs`

**Source:** [`src/NocIfc.Infrastructure/Persistence/Sqlite/SqliteExecutiveIntelStore.cs`](../../../../../src/NocIfc.Infrastructure/Persistence/Sqlite/SqliteExecutiveIntelStore.cs)

## Data projection for executive scoring

Implements `IExecutiveIntelStore`. `GetInputsAsync(sinceUtc, nowUtc)` reads risk-scoring settings, the previous 14 days of daily score history, bounded cyber/physical/recent article sets, recent CISA KEVs, selected nearby crime, and active warning count. The category sets are fixed in the store: cyber includes exploits/vulnerabilities, malware/threats, ICS/OT/SCADA, and cloud/IT infrastructure; physical includes physical/crime, severe weather/natural hazards, and geopolitics/policy.

Caps are 200 cyber articles (score >=50), 150 recent articles (all categories), 100 physical articles (score >=50), 15 recent crime rows (within 1 mile and selected operational categories). KEVs and warnings are bounded by supplied time; warning count honors active, effective, and expiration timestamps. Query ordering is source-defined and used by the scoring/brief pipeline.

`GetRecentScoredArticlesAsync` returns a bounded recent corpus with score >=50 for consumers that need a single scored list. `GetRecentIntelArticlesAsync` returns recent article rows ordered by publication date and ID, without score/status filtering, up to the caller's limit. `SaveDailyThreatScoreAsync` upserts by UTC record date; repeated same-day execution keeps the maximum cyber/physical points observed but refreshes baselines, preventing a later lower partial run from erasing the day's peak.

Risk scoring itself is not performed here. [`ExecutiveIntelQueries`](../../../NocIfc.Application/Features/Dashboard/ExecutiveIntelQueries.md) consumes these inputs and applies mode/override rules; the Dashboard store reads the resulting history separately.
