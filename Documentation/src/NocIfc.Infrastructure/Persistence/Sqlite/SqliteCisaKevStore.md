# `NocIfc.Infrastructure/Persistence/Sqlite/SqliteCisaKevStore.cs`

**Source:** [`src/NocIfc.Infrastructure/Persistence/Sqlite/SqliteCisaKevStore.cs`](../../../../../src/NocIfc.Infrastructure/Persistence/Sqlite/SqliteCisaKevStore.cs)

## Catalog writes and reads

Implements `ICisaKevStore` over `cve_items`. `InsertMissingAsync` removes empty CVE IDs and duplicate IDs within the incoming response, checks existing IDs in chunks of 500, then inserts only new rows in one transaction using `INSERT OR IGNORE` as the final uniqueness/race guard. Nullable metadata remains nullable; missing `DateAdded` falls back to current UTC. The return count is actual rows inserted.

`GetRecentAsync(limit, addedAfterUtc)` returns rows between the cutoff and current UTC, ordered by newest `date_added` then stable CVE/row IDs, and applies the supplied limit. Query bounds/lookback authorization and result mapping belong to `CisaKevQueries`; provider fetch/JSON field validation belongs to `CisaKevCatalogClient`. Retention of old KEV rows is applied by the scheduled database-maintenance operation.
