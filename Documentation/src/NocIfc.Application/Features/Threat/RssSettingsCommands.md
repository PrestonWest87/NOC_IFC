# `RssSettingsCommands`

**Source:** [`src/NocIfc.Application/Features/Threat/RssSettingsCommands.cs`](../../../../../src/NocIfc.Application/Features/Threat/RssSettingsCommands.cs)

## Purpose

Provides RSS catalog reads and administration commands for keyword/feed settings.

## Behavior

Bulk keyword text is split by line and comma; weights outside 1–100 fall back to 10. Bulk feed text maps the first comma-separated field to URL and optional second field to name. `ImportKeywordsCsvAsync` and `ImportFeedsCsvAsync` read a CSV with `CsvRecordParser.ReadTable` (keywords: `word` required, `weight` blank → 10 or a whole number 1–100; feeds: `url` required HTTP(S) without credentials, `name` blank → `New Feed`), reject duplicates within the file, and upsert through the store (`UpsertKeywordsAsync` updates weights by word, `UpsertFeedsAsync` renames by URL); unlike the bulk text, invalid values are errors, not defaults. Keyword weight updates enforce 1–100 and missing IDs throw; deletes delegate to the settings store. API filters require administrator access for mutation endpoints.
