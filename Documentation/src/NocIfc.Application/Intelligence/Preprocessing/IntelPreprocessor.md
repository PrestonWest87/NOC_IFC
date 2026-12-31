# `IntelPreprocessor`

**Source:** [`src/NocIfc.Application/Intelligence/Preprocessing/IntelPreprocessor.cs`](../../../../../src/NocIfc.Application/Intelligence/Preprocessing/IntelPreprocessor.cs)

## Purpose

Runs deterministic, local-only intelligence preparation for Global Brief and Custom Report. It copies and normalizes inputs, performs global cross-domain deduplication, extracts entities, forms per-domain topic clusters, compresses evidence to item bounds, classifies selection floors, and chooses a token-bounded diverse subset.

The operation performs no I/O and does not mutate caller-owned records or collections. Stable IDs/tie-breaks make output independent of input enumeration order. The returned batch reports input, post-dedup, selected, dropped, and estimated-token counts so callers can state coverage limits. See [`IntelPreprocessorContracts`](IntelPreprocessorContracts.md) for limits and output fields and [`LLM Pipeline`](../../../../architecture/LLM_PIPELINE.md) for the application-wide budget and safety policy.
