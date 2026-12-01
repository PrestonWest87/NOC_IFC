# `RssSettingsCommands`

**Source:** [`src/NocIfc.Application/Features/Threat/RssSettingsCommands.cs`](../../../../../src/NocIfc.Application/Features/Threat/RssSettingsCommands.cs)

## Purpose

Provides RSS catalog reads and administration commands for keyword/feed settings.

## Behavior

Bulk keyword text is split by line and comma; weights outside 1–100 fall back to 10. Bulk feed text maps the first comma-separated field to URL and optional second field to name. Keyword weight updates enforce 1–100 and missing IDs throw; deletes delegate to the settings store. API filters require administrator access for mutation endpoints.
