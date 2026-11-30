# `RssCatalog`

**Source:** [`src/NocIfc.Domain/Threat/RssCatalog.cs`](../../../../src/NocIfc.Domain/Threat/RssCatalog.cs)

## Purpose

Defines the feed/keyword settings catalog and the article candidate shape passed from RSS parsing to SQLite ingestion.

## Contract

- `KeywordDirectoryEntry` and `FeedSourceEntry` are editable settings rows; nullable fields reflect the imported legacy schema.
- `RssSettingsCatalog` groups the ordered keyword and feed lists.
- `RssArticleIoc` carries category, indicator type/value, and source context.
- `RssArticleIngestCandidate` carries article content, source/date, score/category/reasons, bubble flag, and extracted indicators before a database ID exists.
