# `NocIfc.Infrastructure/Persistence/Sqlite/SqliteKeywordAnalysisStore.cs`

**Source:** [`src/NocIfc.Infrastructure/Persistence/Sqlite/SqliteKeywordAnalysisStore.cs`](../../../../../src/NocIfc.Infrastructure/Persistence/Sqlite/SqliteKeywordAnalysisStore.cs)

## Analytics queries

Implements `IKeywordAnalysisStore` over `keywords` and `articles`. `GetOverviewAsync` counts totals, computes weight min/max/average, and scans every `keywords_found` JSON array to determine used words/articles. Invalid/non-array keyword JSON is treated as empty by this store's local parser.

`GetKeywordStatsAsync` loads keyword definitions and scans the article keyword arrays to count article-level triggers; it computes `weight × trigger count` contribution, averaging duplicate keyword dictionary weights by word, then uses a fixed sort-key switch and limit. Search filters keyword definitions case-insensitively. The full article-keyword scan is a current implementation cost.

`GetCategoryDistributionAsync` normalizes null/empty category to `General`, computes count/average score/percentage, and optionally filters by a UTC-days cutoff (`days=0` means all time). `GetTimelineAsync` scans all articles after cutoff and groups by day or Sunday-based week key; it returns total/matched count, match percentage, and average score. Empty keyword selects any article with at least one keyword.

## Article/matrix details and recategorization

`GetKeywordArticlesAsync` scans non-null keyword JSON in publication order until `limit` matches are collected; it does not perform keyword JSON matching in SQL. `GetScoreDistributionAsync` builds inclusive integer score buckets through 100 and returns each bucket's most frequent category (`General` for missing category). `GetCategoryKeywordMatrixAsync` counts lowercased keyword occurrences by category and returns top-N words. `GetCategoryDetailsAsync` returns bounded category samples plus top keyword/source counts.

Recategorization is keyset-paged by article ID (`GetRecategorizationBatchAsync`) and updates changed category values in one transaction (`UpdateArticleCategoriesAsync`). The command owns the categorizer, action permission, batch size, and range validation. Read paths scan the stored corpus, so large-corpus performance should be measured before changing their semantics.
