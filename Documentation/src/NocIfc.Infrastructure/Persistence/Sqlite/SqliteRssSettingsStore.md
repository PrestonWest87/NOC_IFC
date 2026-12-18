# `NocIfc.Infrastructure/Persistence/Sqlite/SqliteRssSettingsStore.cs`

**Source:** [`src/NocIfc.Infrastructure/Persistence/Sqlite/SqliteRssSettingsStore.cs`](../../../../../src/NocIfc.Infrastructure/Persistence/Sqlite/SqliteRssSettingsStore.cs)

## Settings catalog and writes

Implements `IRssSettingsStore` for `keywords` and `feed_sources`. `GetCatalogAsync` returns keywords ordered by descending weight and all configured feeds with active flag; feed ordering is not explicitly guaranteed. `AddKeywordsAsync` and `AddFeedsAsync` use `INSERT OR IGNORE` in a transaction, leaving existing keyword weights and feed records unchanged. New feeds default active. `UpsertKeywordsAsync` and `UpsertFeedsAsync` (CSV import) use `INSERT … ON CONFLICT DO UPDATE` in one transaction, updating the weight of an existing word or the name of an existing URL, and return how many rows were new.

`UpdateKeywordWeightAsync` writes the supplied weight in a transaction and returns the persisted row or `null` when the ID is missing. `DeleteKeywordAsync`/`DeleteFeedAsync` delete by ID. The private delete table name is selected only by those two methods, not request input.

Keyword/feed syntax, weight range, feature toggles, action/page grants, and scorer reload behavior belong to `RssSettingsCommands`; this store is intentionally a small data adapter and performs no audit itself.
