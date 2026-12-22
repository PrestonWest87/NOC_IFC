# `ILlmChatCompletionClient`

**Source:** [`src/NocIfc.Application/Abstractions/Llm/ILlmChatCompletionClient.cs`](../../../../../src/NocIfc.Application/Abstractions/Llm/ILlmChatCompletionClient.cs)

## Purpose

Provider-neutral chat-completion port used by report, brief, RCA, and connection-test features.

## Contract

Calls receive validated provider settings, ordered role/content messages, temperature, token ceiling, timeout, and cancellation. The result carries success, optional content, optional safe error text, and the provider finish reason when available. A token-limited response has `Success == false` but may retain nonempty partial content for Regional Grid commands to label explicitly; other callers should treat it as a failure. Endpoint construction, secret handling, redirects, and provider protocols belong to `ProviderAwareLlmClient`.
