# `NocIfc.Infrastructure/Persistence/Sqlite/SqliteRssIngestionStore.cs`

**Source:** [`src/NocIfc.Infrastructure/Persistence/Sqlite/SqliteRssIngestionStore.cs`](../../../../../src/NocIfc.Infrastructure/Persistence/Sqlite/SqliteRssIngestionStore.cs)

## Feed insert and IOC atomicity

Implements `IRssIngestionStore` and `IArticleRescoreStore`. `GetRecentLinksAsync` returns non-null links since a cutoff for the ingestion command's exact-link prefilter. `InsertArticlesAsync` runs article and IOC inserts in one transaction, persists score base/effective value, status/version/time and bounded explanation, and uses `INSERT OR IGNORE` for unique links. Duplicate-link candidates do not create IOC rows. Accepted scoring failures remain as unscored articles rather than being dropped.

## Non-destructive event grouping

`AssignStoryGroupsAsync` loads recent, undated, or pinned article headers, joins shared CVEs across categories, and otherwise joins same-category titles within 24 hours at a normalized LCS ratio of at least 90. Titles over 128 characters require equality; fuzzy comparisons are capped at 2,000 per call. It stores a stable lowercase SHA-256 group ID and never deletes articles or IOCs. Title-only IDs include the earliest publication date so repeated events with the same title on different days do not collide. Score eligibility and source freshness are handled by the application queries.

## Historical rescore persistence

The `IArticleRescoreStore` methods read unversioned/version-old rows in ID order with a maximum batch of 100. `ApplyRescoreBatchAsync` validates each update and commits its derived score fields in one transaction; it does not rewrite source/content, publication date, category, keywords, pins, boosts, or story groups.
