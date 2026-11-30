# `NocIfc.Infrastructure/Persistence/Sqlite/SqliteThreatArticleStore.cs`

**Source:** [`src/NocIfc.Infrastructure/Persistence/Sqlite/SqliteThreatArticleStore.cs`](../../../../../src/NocIfc.Infrastructure/Persistence/Sqlite/SqliteThreatArticleStore.cs)

## Shared article projection

Implements `IThreatArticleStore` and defines the canonical article column ordering/read mapper reused by dashboard/report stores. The row includes title/link/summary/date/source/score/category/keyword JSON, pin/bubble/story data, full content/BLUF, ingestion time, and enrichment state/errors. Malformed `keywords_found` JSON propagates as a parse error rather than being silently normalized.

## Read paths

- `GetPinnedAsync` returns pinned rows newest first.
- `GetLiveAsync` returns unpinned score>=50 rows since a caller cutoff, score descending, with caller limit.
- `GetRecentForInternalRiskAsync` returns all categories after cutoff, newest first, bounded by limit.
- `GetPageAsync` computes total and page metadata, clamps page to `[1,totalPages]`, filters `pinned/live/low`, optional exact category and title/summary LIKE search, and minimum score, then returns ordered rows. Application code validates page size/score/category; LIKE wildcards in search are not escaped here.
- `GetDetailAsync` loads the article, current keyword weights, and associated IOCs. It maps matched stored words to current weights, calculates their unbounded summed total, and returns IOC type/value/context.
- `GetByIdsAsync` accepts 0–100 IDs, deduplicates them, and returns ID-sorted rows.

`SaveAiBlufAsync` updates one BLUF and returns whether a row existed. `TogglePinAsync` toggles the boolean; `BoostScoreAsync` adds the supplied amount but caps the resulting score at 100. Authorization, request bounds, and recalculation policy are in `ThreatArticleQueries`/API.
