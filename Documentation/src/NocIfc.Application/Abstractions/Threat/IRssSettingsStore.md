# `IRssSettingsStore`

**Source:** [`src/NocIfc.Application/Abstractions/Threat/IRssSettingsStore.cs`](../../../../../src/NocIfc.Application/Abstractions/Threat/IRssSettingsStore.cs)

## Purpose

Read/write port for the RSS source and keyword settings catalog.

## Contract

The store reads the combined keyword/feed catalog, bulk-adds or upserts rows, updates keyword weights and feed reliability tiers, and deletes individual keyword/feed rows. Input parsing, tier/weight allowlists, and CSV merge semantics belong to `RssSettingsCommands`; administrator access is enforced by API filters.
