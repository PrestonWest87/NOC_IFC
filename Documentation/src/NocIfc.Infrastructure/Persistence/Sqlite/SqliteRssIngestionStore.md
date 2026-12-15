# `NocIfc.Infrastructure/Persistence/Sqlite/SqliteRssIngestionStore.cs`

**Source:** [`src/NocIfc.Infrastructure/Persistence/Sqlite/SqliteRssIngestionStore.cs`](../../../../../src/NocIfc.Infrastructure/Persistence/Sqlite/SqliteRssIngestionStore.cs)

## Feed insert and IOC atomicity

Implements `IRssIngestionStore`. `GetRecentLinksAsync` returns non-null article links since a cutoff for the ingestion command's exact-link prefilter. `InsertArticlesAsync` runs candidate inserts and IOC inserts in one transaction. Articles use `INSERT OR IGNORE`; accepted rows receive one shared ingestion timestamp, null full content, unpinned state, and enrichment status `pending` for score>=40 or `enriched` below that threshold. For each newly inserted row, its extracted IOCs are inserted with the same timestamp; duplicate-link rows do not create orphan IOC rows.

## Bounded recent deduplication

`DeduplicateRecentArticlesAsync` loads headers from the supplied publication cutoff and first marks repeated exact links as duplicates, retaining the earliest ID. Remaining rows are bucketed by URL authority (or source fallback), publication hour, and title-length band. Within buckets it compares normalized lowercase titles using a longest-common-subsequence ratio; ratio >85 removes the later row. It performs at most 2,000 fuzzy comparisons per call. Titles longer than 128 characters are only considered duplicates if exactly equal. The source `shortcut:` comment records the comparison bound and when indexed matching is warranted.

The comparison cap stops later buckets when reached; it does not scan all possible pairs. Deletes are committed in chunks of at most 500 IDs in one transaction. IOC cleanup for any orphans is also run by scheduled database maintenance. Scoring/categorization/IOC extraction and feed-level error handling are in `RssFeedFetchCommands`.
