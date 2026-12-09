# `AiopsSitrepQueries`

**Source:** [`src/NocIfc.Application/Features/AIOps/AiopsSitrepQueries.cs`](../../../../../src/NocIfc.Application/Features/AIOps/AiopsSitrepQueries.cs)

## Purpose

Builds a deterministic all-site SITREP and optionally prepends a short LLM executive summary.

## Behavior

`GenerateAsync` returns `null` when the analysis query denies all-site access. The deterministic report always describes active clusters; each cluster whose site has alert triggers in the last 60 days also gets a **Repeat History** line with that count. If no alerts exist it returns the grid-operational message. When alerts exist and the saved AI profile is active, it sends a two-sentence prompt at temperature 0.1 with a 300-second timeout. Disabled AI, failed/empty responses, or `[WARN]` output leave the deterministic report intact.
