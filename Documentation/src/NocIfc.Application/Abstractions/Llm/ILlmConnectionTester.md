# `ILlmConnectionTester`

**Source:** [`src/NocIfc.Application/Abstractions/Llm/ILlmConnectionTester.cs`](../../../../../src/NocIfc.Application/Abstractions/Llm/ILlmConnectionTester.cs)

## Purpose

Tests connectivity and model configuration for a selected LLM provider without coupling settings commands to provider HTTP APIs.

## Contract

`LlmProviderSettings` contains provider, endpoint, API key, model name, and an optional vLLM thinking-mode override; saved AI settings pass the override to every workflow, while the connection-test API can use the current form value. The setting is fingerprinted for completion caching. Callers keep the key write-only. `TestAsync` returns a user-safe success/message result and receives cancellation. Private-endpoint policy and provider-specific request construction are implementation responsibilities.
