# `IRssSettingsStore`

**Source:** [`src/NocIfc.Application/Abstractions/Threat/IRssSettingsStore.cs`](../../../../../src/NocIfc.Application/Abstractions/Threat/IRssSettingsStore.cs)

## Purpose

Read/write port for the RSS source and keyword settings catalog.

## Contract

The store reads the combined catalog, bulk-adds keyword/feed rows, upserts them for CSV import (`UpsertKeywordsAsync` matches by word and updates the weight; `UpsertFeedsAsync` matches by URL and renames; each returns how many rows were added and never deletes), updates one keyword weight, and deletes individual keyword/feed rows. Input parsing and numeric bounds belong to `RssSettingsCommands`; administrator access is enforced by API filters.
