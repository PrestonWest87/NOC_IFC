# `ILlmConnectionTester`

**Source:** [`src/NocIfc.Application/Abstractions/Llm/ILlmConnectionTester.cs`](../../../../../src/NocIfc.Application/Abstractions/Llm/ILlmConnectionTester.cs)

## Purpose

Tests connectivity and model configuration for a selected LLM provider without coupling settings commands to provider HTTP APIs.

## Contract

`LlmProviderSettings` contains provider, endpoint, API key, model name, and an optional vLLM thinking-mode override; callers keep the key write-only. `TestAsync` returns a user-safe success/message result and receives cancellation. Private-endpoint policy and provider-specific request construction are implementation responsibilities.
