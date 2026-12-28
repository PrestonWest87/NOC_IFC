# `IntelSentenceCompressor`

**Source:** [`src/NocIfc.Application/Intelligence/Preprocessing/IntelSentenceCompressor.cs`](../../../../../src/NocIfc.Application/Intelligence/Preprocessing/IntelSentenceCompressor.cs)

## Behavior

The compressor counts the title and content together against each item's token ceiling. If the complete normalized source text fits, it preserves it. Otherwise it ranks sentences by query-term, extracted-entity, and title overlap, adds only positive-signal sentences while the full prompt remains within budget, and restores original sentence order. If no sentence has a positive signal, it leaves the body empty rather than padding the prompt with an arbitrary sentence; a bounded title can still identify the source item. Any character truncation ends at a token boundary found by the shared text tokenizer.

Compression is extractive: it does not paraphrase, infer missing facts, or remove the separate original-content/provenance fields from the returned record.
