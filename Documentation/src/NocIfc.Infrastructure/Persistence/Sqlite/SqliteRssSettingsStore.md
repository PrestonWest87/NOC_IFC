# `NocIfc.Infrastructure/Persistence/Sqlite/SqliteRssSettingsStore.cs`

**Source:** [`src/NocIfc.Infrastructure/Persistence/Sqlite/SqliteRssSettingsStore.cs`](../../../../../src/NocIfc.Infrastructure/Persistence/Sqlite/SqliteRssSettingsStore.cs)

## Settings catalog and writes

Implements `IRssSettingsStore` for `keywords` and `feed_sources`. `GetCatalogAsync` returns keywords ordered by descending weight and feeds with active state/reliability tier. `AddKeywordsAsync` and `AddFeedsAsync` use `INSERT OR IGNORE` in a transaction; new feeds default active and to neutral `unknown` reliability. `UpsertFeedsAsync` updates the name by URL and updates reliability only when the import explicitly supplies a tier, preserving existing tier on legacy CSV rows.

`UpdateKeywordWeightAsync` and `UpdateFeedReliabilityTierAsync` write and return the persisted row or `null` when the ID is missing. `DeleteKeywordAsync`/`DeleteFeedAsync` delete by ID. The private delete table name is selected only by those two methods, not request input.

Keyword/feed syntax, reliability allowlist, weight range, feature toggles, and action/page grants belong to `RssSettingsCommands`; this store is intentionally a small data adapter and performs no audit itself.
