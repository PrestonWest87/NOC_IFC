# `IntelPreprocessor` Internals

**Source:** [`src/NocIfc.Application/Intelligence/Preprocessing/IntelPreprocessorInternals.cs`](../../../../../src/NocIfc.Application/Intelligence/Preprocessing/IntelPreprocessorInternals.cs)

## Internal helpers

`IntelWorkingItem` holds normalized representative/member data and preprocessing state without changing the public raw-input contract. `IntelTokenEstimator` uses the supplied counter or `ceil(UTF-8 byte count / 4)` and rejects negative counter results. `IntelStableHash` provides deterministic SHA-256-derived short identifiers.

`IntelTextAlgorithms` centralizes stable whitespace/domain normalization, Unicode tokenization and stop words, summary/content joining, sentence splitting, URL canonicalization (including removal of common tracking parameters), stable distinct ordering, and fuzzy-comparison helpers. These routines are deterministic and local; they do not establish source truth or call a model.
