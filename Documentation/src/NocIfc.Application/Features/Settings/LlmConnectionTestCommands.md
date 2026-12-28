# `LlmConnectionTestCommands`

**Source:** [`src/NocIfc.Application/Features/Settings/LlmConnectionTestCommands.cs`](../../../../../src/NocIfc.Application/Features/Settings/LlmConnectionTestCommands.cs)

## Purpose

Validates a temporary LLM connection-test request and invokes the provider-neutral tester.

## Behavior

Provider defaults to `openai_compatible`; allowed values are OpenAI-compatible, Ollama OpenAI/native, and vLLM. Endpoint/model/key lengths are bounded, endpoint and model are required, and a blank request key falls back to the saved key for that provider. An optional nullable thinking flag is passed to the vLLM connection-test request; null omits the provider-specific field. The result is a safe success/message pair; request settings and key are not persisted here.
