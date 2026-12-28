# `NocIfc.Infrastructure/Persistence/Sqlite/SqliteExecutiveIntelStore.cs`

**Source:** [`src/NocIfc.Infrastructure/Persistence/Sqlite/SqliteExecutiveIntelStore.cs`](../../../../../src/NocIfc.Infrastructure/Persistence/Sqlite/SqliteExecutiveIntelStore.cs)

## Data projection for executive scoring

Implements `IExecutiveIntelStore`. `GetInputsAsync(sinceUtc, nowUtc)` reads risk settings, the previous 14 days of daily history, bounded status-qualified cyber/physical/recent article sets, feed reliability tiers, threat source sync states, recent/active CISA KEVs, nearby crime, and active warnings. Cyber/physical category sets are fixed in the store.

Caps are 200 cyber articles, 150 recent articles, 100 physical articles, and 15 nearby crime rows (within 1 mile and selected operational categories). Article, history, KEV, crime, and hazard timestamps later than the supplied `nowUtc` are excluded. Article and crime orderings include stable ID tie-breaks; KEVs use date/CVE/ID ordering. Article predicates use shared score/status rules; warning count honors active/effective/expiration timestamps. These query orders and bounds define the deterministic scoring/brief input snapshot.

`GetRecentScoredArticlesAsync` returns a bounded HIGH/CRITICAL `scored` corpus. `GetRecentIntelArticlesAsync` returns up to the caller's bound of all article score/status classes published since the requested time, ordered newest publication first; the Global Brief relevance map determines which supplied records are in scope. `SaveDailyThreatScoreAsync` upserts by UTC record date; repeated same-day execution keeps the maximum calculated cyber/physical scores observed but refreshes baselines, preventing a later lower partial run from erasing the day's peak.

Risk scoring itself is not performed here. [`ExecutiveIntelQueries`](../../../NocIfc.Application/Features/Dashboard/ExecutiveIntelQueries.md) consumes these inputs and applies mode/override rules; the Dashboard store reads the resulting history separately.
