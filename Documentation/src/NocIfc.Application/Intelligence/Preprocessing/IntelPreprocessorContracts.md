# `IntelPreprocessor` Contracts

**Source:** [`src/NocIfc.Application/Intelligence/Preprocessing/IntelPreprocessorContracts.cs`](../../../../../src/NocIfc.Application/Intelligence/Preprocessing/IntelPreprocessorContracts.cs)

## Inputs and options

`RawIntelItem` is a source-shaped record. It contains source/domain identity, text, URL/time, tags, CVEs/entity tags, corroboration, metadata, optional location/region, source flags, and an optional relevance score. The preprocessor copies and normalizes collections before use.

`IntelPreprocessorOptions` defaults:

- 6,000 total output tokens;
- 320 tokens per item;
- 100 selected items;
- fuzzy similarity of 96/100;
- topic similarity of 0.32;
- 12 members per topic cluster;
- MMR lambda of 0.72;
- one item for each available OT/ICS, Arkansas-hazard, KEV, and cloud floor.

The optional token counter must be stable and return nonnegative values. If it is absent, the fallback estimate is `ceil(UTF-8 bytes / 4)`.

## Results

`PreprocessedIntelItem` preserves representative and merged source IDs/URLs/domains, original and compressed content, CVE/entity tags, topic IDs, per-source metadata/corroboration, duplicate count, token estimate, selection score, and rank. `PreprocessedIntelBatch` includes selected items plus input/dedup/selection/drop counts and total estimated tokens. Floors are best-effort under the total item and token bounds; missing or over-budget evidence is not fabricated.
