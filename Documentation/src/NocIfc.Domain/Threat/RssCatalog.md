# `RssCatalog`

**Source:** [`src/NocIfc.Domain/Threat/RssCatalog.cs`](../../../../src/NocIfc.Domain/Threat/RssCatalog.cs)

## Purpose

Defines the feed/keyword settings catalog and the article candidate shape passed from RSS parsing to SQLite ingestion.

## Contract

- `KeywordDirectoryEntry` and `FeedSourceEntry` are editable settings rows; nullable fields reflect the imported legacy schema.
- `RssSettingsCatalog` groups the ordered keyword and feed lists.
- `RssArticleIngestCandidate` carries article title/link/summary, source/date, category, matched keywords, and its contextual score assessment before a database ID exists.
