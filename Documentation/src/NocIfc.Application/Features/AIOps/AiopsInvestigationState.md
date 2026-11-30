# `AiopsInvestigationState`

**Source:** [`src/NocIfc.Application/Features/AIOps/AiopsInvestigationState.cs`](../../../../../src/NocIfc.Application/Features/AIOps/AiopsInvestigationState.cs)

## Purpose

Stores process-local site investigation toggles for AIOps WebSocket updates.

## Contract

`Set(site, true)` inserts the site into a concurrent ordinal set; `Set(site, false)` removes it. `GetSites` returns a sorted snapshot. State is not persisted and is lost when the API process restarts; authorization/filtering is applied by the WebSocket/dashboard callers.
