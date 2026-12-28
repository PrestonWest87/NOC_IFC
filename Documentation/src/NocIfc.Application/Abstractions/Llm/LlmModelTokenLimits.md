# `LlmModelTokenLimits`

**Source:** [`src/NocIfc.Application/Abstractions/Llm/LlmModelTokenLimits.cs`](../../../../../src/NocIfc.Application/Abstractions/Llm/LlmModelTokenLimits.cs)

## Purpose and bounds

Provider-neutral model capability record for maximum input, maximum output, and (when published) shared context tokens. Missing metadata uses the conservative configured fallback of 245,760 input tokens and 16,384 output tokens. Provider-published output limits above 16,384 are capped at that model-generation ceiling; smaller provider limits remain effective. The normal unset task input budget remains 128,000 tokens.

`ClampInputBudget` applies the configured/task input preference, respects the discovered input maximum, and, for shared-context models, reserves the requested output allowance plus a safety margin. `ClampOutputBudget` retains smaller per-task ceilings and never exceeds 16,384 tokens or the provider's lower limit. `ContextSafetyReserveTokens` is shared with the provider adapter and application batch planning so both use the same context margin and [`LlmPromptTokenEstimator`](LlmPromptTokenEstimator.md). Input token estimates use [`TiktokenLlmTokenCounter`](TiktokenLlmTokenCounter.md) when its embedded vocabularies load.
