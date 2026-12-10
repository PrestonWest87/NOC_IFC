# `RssSettingsCommands`

**Source:** [`src/NocIfc.Application/Features/Threat/RssSettingsCommands.cs`](../../../../../src/NocIfc.Application/Features/Threat/RssSettingsCommands.cs)

## Purpose

Provides RSS catalog reads and administration commands for keyword/feed settings.

## Behavior

Bulk keyword text is split by line and comma; weights outside 1–100 fall back to 10. Bulk feed text maps URL/name and optional reliability tier. CSV imports validate the feed tier against `unknown`, `low`, `medium`, and `high`; an omitted tier preserves the current tier for an existing URL and defaults a new feed to `unknown`. Keyword weight updates enforce 1–100; feed-tier updates validate the feed ID and enum value and report a missing ID. Deletes delegate to the settings store. API filters require administrator access for mutations.
