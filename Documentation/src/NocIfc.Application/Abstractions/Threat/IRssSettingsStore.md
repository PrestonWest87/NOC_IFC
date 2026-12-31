# `IRssSettingsStore`

**Source:** [`src/NocIfc.Application/Abstractions/Threat/IRssSettingsStore.cs`](../../../../../src/NocIfc.Application/Abstractions/Threat/IRssSettingsStore.cs)

## Purpose

Read/write port for the RSS source and keyword settings catalog.

## Contract

The store reads the combined keyword/feed catalog and supports these changes:

- Bulk-add keyword or feed rows.
- Merge CSV imports with `UpsertKeywordsAsync` and `UpsertFeedsAsync`. The keyword method matches by word and updates the weight. The feed method matches by URL and renames the feed. Both return added rows and never delete data.
- Update one keyword weight or feed reliability tier.
- Delete an individual keyword or feed row.

`RssSettingsCommands` handles input parsing, tier/weight allowlists, and CSV merge semantics. API filters enforce authorization.
