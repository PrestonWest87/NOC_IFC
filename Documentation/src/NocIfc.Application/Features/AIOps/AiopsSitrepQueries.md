# `AiopsSitrepQueries`

**Source:** [`src/NocIfc.Application/Features/AIOps/AiopsSitrepQueries.cs`](../../../../../src/NocIfc.Application/Features/AIOps/AiopsSitrepQueries.cs)

## Purpose

Builds a deterministic all-site SITREP and optionally prepends a short LLM executive summary.

## Behavior

`GenerateAsync` returns `null` when the analysis query denies all-site access. The deterministic report always describes active clusters; if no alerts exist it returns the grid-operational message. When alerts exist and the saved AI profile is active, it sends a two-sentence prompt at temperature 0.1 with a 300-second timeout and clamps its task budget to discovered model limits (245,760 input/16,384 output fallback). The supplied report is marked as untrusted evidence. The shared provider adapter stitches output-limit continuations; disabled AI or any incomplete/failed response leaves the deterministic report intact.
