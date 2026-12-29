# `LlmModelTokenLimits`

**Source:** [`src/NocIfc.Application/Abstractions/Llm/LlmModelTokenLimits.cs`](../../../../../src/NocIfc.Application/Abstractions/Llm/LlmModelTokenLimits.cs)

## Purpose and bounds

Provider-neutral model capability record for maximum input, maximum output, and (when published) shared context tokens. Missing metadata uses the fallback of 245,760 input tokens and 16,384 output tokens. Provider-published output limits are honored without a fixed application ceiling; the effective maximum is still bounded by a published shared-context limit. The normal unset task input budget remains 128,000 tokens.

`ClampInputBudget` applies the configured/task input preference and discovered input maximum; shared-context models reserve output and a safety margin. `MaximumOutputBudget` reflects the provider maximum (or fallback) bounded by published context, while `ClampOutputBudget` also respects a caller's smaller task ceiling. Large briefs can request the complete provider maximum; the provider adapter further clamps it to remaining context after the actual prompt and safety reserve. `ContextSafetyReserveTokens` is shared with the adapter and application batch planning so both use the same context margin and [`LlmPromptTokenEstimator`](LlmPromptTokenEstimator.md). Input token estimates use [`TiktokenLlmTokenCounter`](TiktokenLlmTokenCounter.md) when its embedded vocabularies load.
