# `NocIfc.Infrastructure/Integrations/Llm/ProviderAwareLlmClient.cs`

**Source:** [`src/NocIfc.Infrastructure/Integrations/Llm/ProviderAwareLlmClient.cs`](../../../../../src/NocIfc.Infrastructure/Integrations/Llm/ProviderAwareLlmClient.cs)

## Types and interfaces

`ProviderAwareLlmClient` implements both `ILlmChatCompletionClient` and `ILlmConnectionTester`; `LlmEndpointPolicy` is the startup snapshot that controls whether non-local providers may target private addresses. One client supports `openai_compatible`, `ollama_openai`, `ollama_native`, and `vllm` request/response protocols.

## Endpoint policy

`TryBuildChatUri` requires an absolute HTTP(S) URL with no user-info, query, or fragment and constructs the correct `/chat/completions` or Ollama `/api/chat` path. Before sending, DNS is resolved; unless `AllowPrivateEndpoints` is set, public-compatible providers may not target private/loopback addresses. The three explicit local providers may target private/loopback addresses but still reject reserved/unsafe ranges. This is a preflight DNS policy; the `HttpClient` transport is separately composed by the Worker/API host and does not pin the resolved address.

## Request, response, and failure handling

Requests require endpoint, model name, at least one message, positive `maxTokens`, and positive timeout. OpenAI-compatible protocols use `max_tokens`; native Ollama uses `options.num_predict` and `stream:false`. An optional API key is sent as Bearer authorization. A linked cancellation source enforces the per-request deadline. Responses are capped at 1 MiB and parsed according to the selected provider. Empty output is a failure. For output-token-limit finish reasons, the result is unsuccessful and includes both the partial content and finish reason so callers can make an explicit policy decision. Regional Grid brief commands visibly label nonempty partial text; other LLM callers still treat unsuccessful results as failures.

Provider HTTP errors, DNS/connection errors, timeouts, empty output, malformed JSON/protocol responses, and unexpected failures become `LlmChatCompletionResult(false, ..., safeMessage)` instead of leaking exception detail. When present, `finish_reason` (`done_reason` for native Ollama) is retained on the result; `length`/token-limit reasons mark the result unsuccessful while preserving nonempty partial content for caller-specific handling. Caller cancellation is distinguished from timeout and is not converted into a normal provider failure. `TestAsync` uses a fixed `CONNECTION_OK` prompt with a 30-second timeout and limits echoed model output to 240 characters.

## Callers

The API host uses this for saved-configuration connection tests; the Worker uses it for scheduled brief/report generation. [`LlmConnectionTestCommands`](../../../NocIfc.Application/Features/Settings/LlmConnectionTestCommands.md) supplies validation and UI result mapping. [LLM operations](../../../../OPERATIONS_REFERENCE.md) documents supported providers and endpoint setup.
