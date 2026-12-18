# `NocIfc.Infrastructure/Persistence/Sqlite/SqliteThreatArticleStore.cs`

**Source:** [`src/NocIfc.Infrastructure/Persistence/Sqlite/SqliteThreatArticleStore.cs`](../../../../../src/NocIfc.Infrastructure/Persistence/Sqlite/SqliteThreatArticleStore.cs)

## Shared article projection

Implements `IThreatArticleStore` and defines the canonical article column ordering/read mapper reused by dashboard/report stores. The row includes source/article fields plus score base, manual boost, legacy score, status, method version/time, bounded score details, and story group. Malformed `keywords_found` JSON propagates as a parse error rather than being silently normalized.

## Read paths

- `GetPinnedAsync` returns pinned rows newest first.
- `GetLiveAsync` returns unpinned `scored` HIGH/CRITICAL rows since a caller cutoff, score descending, with caller limit.
- `GetRecentForInternalRiskAsync` returns WATCH-or-higher scored/eligible-uncertain rows, all categories, newest first, bounded by limit.
- `GetPageAsync` filters `pinned/live/low/search/unscored`, optional exact category and title/summary LIKE search, and minimum score, then returns ordered rows. Unscored/legacy rows are explicitly queryable and are not given a new-method band. Application code validates page size/score/category; LIKE wildcards in search are not escaped here.
- `GetDetailAsync` loads the article, current keyword weights, and associated IOCs. It maps matched stored words to current weights, calculates their unbounded summed total, and returns IOC type/value/context.
- `GetByIdsAsync` accepts 0–100 IDs, deduplicates them, and returns ID-sorted rows.

`SaveAiBlufAsync` updates one BLUF and returns whether a row existed. `TogglePinAsync` toggles the boolean; `BoostScoreAsync` updates the separate manual boost and effective score, capped at 100. Authorization and request bounds are in `ThreatArticleQueries`/API.
