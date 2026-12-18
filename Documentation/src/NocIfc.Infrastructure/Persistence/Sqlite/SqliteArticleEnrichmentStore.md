# `NocIfc.Infrastructure/Persistence/Sqlite/SqliteArticleEnrichmentStore.cs`

**Source:** [`src/NocIfc.Infrastructure/Persistence/Sqlite/SqliteArticleEnrichmentStore.cs`](../../../../../src/NocIfc.Infrastructure/Persistence/Sqlite/SqliteArticleEnrichmentStore.cs)

## Claim and status transition

Implements `IArticleEnrichmentStore`. `ClaimPendingAsync` validates a batch size of 1–100, transactionally selects `scored` WATCH-or-higher articles in `pending`/`failed` state with attempts<3 and a nonempty link, ordered highest score then oldest ingestion. It marks each selected row `content_pending` and increments attempts before commit, preventing concurrent workers from claiming the same row under SQLite's write lock.

`SaveEnrichedAsync` rejects content longer than 200,000 characters, then stores it, marks `enriched`, timestamps success, and clears prior error. `SaveFailureAsync` marks `failed` and truncates error text to 500 characters. This adapter does not validate article URLs; `PublicArticleContentClient` provides URL/IP protection before external fetch.

Only `pending`/`failed` rows are claimable. If a process stops after committing `content_pending`, this store does not reclaim that state; attempts stay incremented and another recovery policy would require an explicit status-recovery change. `ArticleEnrichmentCommands` handles retries and fetch outcomes.
