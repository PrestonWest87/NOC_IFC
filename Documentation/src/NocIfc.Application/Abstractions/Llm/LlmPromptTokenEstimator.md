# `LlmPromptTokenEstimator`

**Source:** [`src/NocIfc.Application/Abstractions/Llm/LlmPromptTokenEstimator.cs`](../../../../../src/NocIfc.Application/Abstractions/Llm/LlmPromptTokenEstimator.cs)

## Purpose and behavior

Provides the shared deterministic prompt-token estimate used by provider request enforcement and callers that need a whole-message estimate. It delegates text/chat counting to [`ILlmTokenCounter`](ILlmTokenCounter.md), normally [`TiktokenLlmTokenCounter`](TiktokenLlmTokenCounter.md), and includes message framing. The offline BPE path applies an 8% margin; its legacy fallback applies 25%. This remains a safe estimate, not provider-reported usage or a guarantee of exact token use.

Keep final request checks and caller-side estimates on the same token counter/model name so they do not plan against different encodings. `ProviderAwareLlmClient` uses this estimator before sending requests and when sizing output/context; the shared [`LlmBatchPlanner`](LlmBatchPlanner.md) also counts complete prompt wrappers and evidence units.
