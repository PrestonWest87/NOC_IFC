# `LlmConnectionTestCommands`

**Source:** [`src/NocIfc.Application/Features/Settings/LlmConnectionTestCommands.cs`](../../../../../src/NocIfc.Application/Features/Settings/LlmConnectionTestCommands.cs)

## Purpose

Validates a temporary LLM connection-test request and invokes the provider-neutral tester.

## Behavior

Provider defaults to `openai_compatible`; allowed values are OpenAI-compatible, Ollama OpenAI/native, and vLLM. Endpoint/model/key lengths are bounded, endpoint and model are required, and a blank request key falls back to the saved key for that provider. The result is a safe success/message pair; the request key is not persisted here.
