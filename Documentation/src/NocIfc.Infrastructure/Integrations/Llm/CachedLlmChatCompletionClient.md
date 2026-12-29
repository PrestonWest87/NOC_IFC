# `CachedLlmChatCompletionClient`

**Source:** [`src/NocIfc.Infrastructure/Integrations/Llm/CachedLlmChatCompletionClient.cs`](../../../../../src/NocIfc.Infrastructure/Integrations/Llm/CachedLlmChatCompletionClient.cs)

## Purpose and cache policy

Decorates [`ProviderAwareLlmClient`](ProviderAwareLlmClient.md) with a six-hour persistent completion cache. Only successful, non-empty results up to one million characters without a known output-limit finish reason are stored. Cache reads/writes are fail-open: a storage error is logged and a cache miss continues to provider inference. Model-limit discovery bypasses the completion cache. `CompleteUncachedAsync` bypasses cached reads, persistence, and in-process in-flight request sharing; manually started Global Brief generations use it for all completion stages, while scheduled runs use normal caching.

The key comes from [`LlmCompletionFingerprint`](../../../NocIfc.Application/Abstractions/Llm/LlmCompletionFingerprint.md); prompt text and raw API keys are not stored in the key or cache metadata. Identical concurrent requests in the process share one provider task. A waiting caller may cancel independently; that cancellation does not cancel the shared request, which remains bounded by the provider timeout.
