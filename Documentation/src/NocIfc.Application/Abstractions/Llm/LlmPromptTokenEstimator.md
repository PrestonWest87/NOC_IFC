# `LlmPromptTokenEstimator`

**Source:** [`src/NocIfc.Application/Abstractions/Llm/LlmPromptTokenEstimator.cs`](../../../../../src/NocIfc.Application/Abstractions/Llm/LlmPromptTokenEstimator.cs)

## Purpose and behavior

Provides the shared deterministic prompt-token estimate used by both application batch planning and provider request enforcement. It includes per-message overhead, estimates ASCII word fragments and punctuation, counts non-ASCII letters conservatively, and applies an additional 25% margin. This is a safe planning estimate, not a provider tokenizer or a guarantee of exact token use.

Keep batching and final request checks on this same implementation so they do not plan against different estimates. The Global Brief uses it to pack map and reduction inputs within discovered stage budgets and fails explicitly when an individual input cannot fit; `ProviderAwareLlmClient` uses it before sending requests and when sizing output/context.
