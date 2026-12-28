# `ILlmChatCompletionClient`

**Source:** [`src/NocIfc.Application/Abstractions/Llm/ILlmChatCompletionClient.cs`](../../../../../src/NocIfc.Application/Abstractions/Llm/ILlmChatCompletionClient.cs)

## Purpose

Provider-neutral chat-completion port used by report, brief, RCA, and connection-test features.

## Contract

`GetModelTokenLimitsAsync` returns the selected model's discovered input/output/context limits; implementations that cannot discover them use the shared 245,760-input/16,384-output baseline. `CompleteAsync` receives validated provider settings, ordered role/content messages, temperature, a per-task token ceiling, timeout, and cancellation. The result carries success, optional content, optional safe error text, provider finish reason, and provider-reported token usage when available. `CompleteUncachedAsync` defaults to normal completion; the SQLite-cache decorator overrides it to call the provider without reading, storing, or coalescing a cached response. The shared provider adapter clamps each request and stitches output-limit continuations using [`LlmPromptTokenEstimator`](LlmPromptTokenEstimator.md), which delegates to [`ILlmTokenCounter`](ILlmTokenCounter.md); if continuation cannot complete, `Success == false` may retain partial content. Regional Grid labels that partial text explicitly, while other callers must reject it. Endpoint construction, secret handling, redirects, and provider protocols belong to `ProviderAwareLlmClient`; API/Worker chat registrations add the SQLite-backed [`CachedLlmChatCompletionClient`](../../../NocIfc.Infrastructure/Integrations/Llm/CachedLlmChatCompletionClient.md).
