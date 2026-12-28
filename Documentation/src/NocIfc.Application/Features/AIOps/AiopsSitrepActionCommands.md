# `AiopsSitrepActionCommands`

**Source:** [`src/NocIfc.Application/Features/AIOps/AiopsSitrepActionCommands.cs`](../../../../../src/NocIfc.Application/Features/AIOps/AiopsSitrepActionCommands.cs)

## Purpose

Implements the three Dashboard SITREP actions: rolling-summary refresh, scoring rationale, and KEV security audit.

## Authorization and data flow

`RequiredPermission` maps each action name to its grant; scoring rationale and security audit additionally require all site types. Rolling refresh reads the prior 24 hours of bounded article/hazard/cloud inputs and saves only successful output. Scoring rationale caps article/crime/KEV inputs and map/reduces article batches. Security audit loads up to 50 recent KEVs, compares them with configured tech-stack text, and synthesizes only non-CLEAR matches. Each external record, tech-stack value, and map output is marked as untrusted evidence. The audit requires one JSON decision per record with exact IDs/CVEs/citations, validates the reduction against the complete matched-record set, and returns a warning rather than `CLEAR` on malformed, missing, extra, duplicate, or truncated output. C# owns record coverage and counts.

LLM provider, API key, model, configured context preference, per-task output ceiling, and five-minute timeout come from the selected stored AI profile. Discovered model limits cap requests, with a 245,760-input/16,384-output fallback when metadata is unavailable; output-limit continuations are stitched by the shared adapter. Disabled, empty, incomplete, or failing LLM calls return error/warning results without saving a failed rolling summary or reporting an incomplete evidence pass as complete. Successful report-like output is emoji-stripped before it is saved or returned.
