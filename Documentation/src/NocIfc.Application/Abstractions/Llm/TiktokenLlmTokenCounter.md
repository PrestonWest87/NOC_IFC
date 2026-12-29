# `TiktokenLlmTokenCounter`

**Source:** [`src/NocIfc.Application/Abstractions/Llm/TiktokenLlmTokenCounter.cs`](../../../../../src/NocIfc.Application/Abstractions/Llm/TiktokenLlmTokenCounter.cs)

## Purpose and encoding selection

Provides an offline BPE implementation of [`ILlmTokenCounter`](ILlmTokenCounter.md), backed by the embedded `o200k_base` and `cl100k_base` vocabularies. Model names for GPT-3.5 and legacy GPT-4 use `cl100k_base`; modern/unknown names use `o200k_base`, including GPT-4.1, GPT-4o, and Qwen 4.

Text counts apply an 8% upward margin. Chat counts add system/user message framing before the same margin. Tokenizer initialization/counting failures fall back to the legacy conservative character heuristic with a 25% margin. Tokenizer instances are lazily initialized once and shared; no network call or model metadata lookup is performed here.
