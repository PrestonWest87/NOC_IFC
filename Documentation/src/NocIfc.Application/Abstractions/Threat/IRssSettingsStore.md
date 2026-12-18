# `IRssSettingsStore`

**Source:** [`src/NocIfc.Application/Abstractions/Threat/IRssSettingsStore.cs`](../../../../../src/NocIfc.Application/Abstractions/Threat/IRssSettingsStore.cs)

## Purpose

Read/write port for the RSS source and keyword settings catalog.

## Contract

The store reads the combined keyword/feed catalog, bulk-adds keyword/feed rows, upserts them for CSV import (`UpsertKeywordsAsync` matches by word and updates the weight; `UpsertFeedsAsync` matches by URL and renames; each returns added rows and never deletes), updates one keyword weight or feed reliability tier, and deletes individual keyword/feed rows. Input parsing, tier/weight allowlists, and CSV merge semantics belong to `RssSettingsCommands`; authorization is enforced by API filters.
