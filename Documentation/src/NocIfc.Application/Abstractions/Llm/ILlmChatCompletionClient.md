# `ILlmChatCompletionClient`

**Source:** [`src/NocIfc.Application/Abstractions/Llm/ILlmChatCompletionClient.cs`](../../../../../src/NocIfc.Application/Abstractions/Llm/ILlmChatCompletionClient.cs)

## Purpose

Provider-neutral chat-completion port used by report, brief, RCA, and connection-test features.

## Contract

Calls receive validated provider settings, ordered role/content messages, temperature, token ceiling, timeout, and cancellation. The result carries success, optional content, and optional safe error text; endpoint construction, secret handling, redirects, and provider protocols belong to `ProviderAwareLlmClient`.
