# `NocIfc.Infrastructure/Persistence/Sqlite/SqliteThreatHuntingStore.cs`

**Source:** [`src/NocIfc.Infrastructure/Persistence/Sqlite/SqliteThreatHuntingStore.cs`](../../../../../src/NocIfc.Infrastructure/Persistence/Sqlite/SqliteThreatHuntingStore.cs)

## IOC, article, and Elastic reads

Implements `IThreatHuntingStore` for `extracted_iocs`, `articles`, and `elastic_events`.

- `GetRecentIocsAsync` joins IOCs to articles for link/title context, filters by detection cutoff, orders newest first, and applies the supplied limit.
- `SearchArticlesAsync` builds one parameterized OR term group over title/summary/full content, escaping backslash, `%`, and `_` so user phrases are literal LIKE terms. Results are restricted to the caller's publication cutoff through current UTC and ordered publication-date/ID descending. The caller must provide at least one validated term and a bounded limit; empty terms would form invalid SQL.
- `GetElasticEventsAsync` runs a count plus page query since a cutoff, newest first, and returns caller page/page-size/hour metadata. Page and size bounds are enforced above this store.
- `AddElasticEventsAsync` ignores blank IDs, inserts a bounded caller batch in one transaction, and deduplicates on new ID or legacy ID before insert; the DB's unique key remains the final race guard. Missing timestamps default to current UTC.

IOC search/grouping, CVE pivots, request limits, permission checks, and remote Elastic fetch behavior are owned by `ThreatHuntingQueries`/`ThreatHuntingCommands` and `ElasticSearchClient`.
