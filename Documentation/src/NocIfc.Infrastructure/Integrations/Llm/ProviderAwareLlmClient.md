# `NocIfc.Infrastructure/Integrations/Llm/ProviderAwareLlmClient.cs`

**Source:** [`src/NocIfc.Infrastructure/Integrations/Llm/ProviderAwareLlmClient.cs`](../../../../../src/NocIfc.Infrastructure/Integrations/Llm/ProviderAwareLlmClient.cs)

## Types and interfaces

`ProviderAwareLlmClient` implements both `ILlmChatCompletionClient` and `ILlmConnectionTester`; `LlmEndpointPolicy` is the startup snapshot that controls whether non-local providers may target private addresses. One client supports `openai_compatible`, `ollama_openai`, `ollama_native`, and `vllm` request/response protocols.

## Endpoint policy

`TryBuildChatUri` requires an absolute HTTP(S) URL. The URL cannot contain user-info, a query, or a fragment. The method builds the correct `/chat/completions` or Ollama `/api/chat` path.

Before sending, the client resolves DNS. Unless `AllowPrivateEndpoints` is set, public-compatible providers cannot target private or loopback addresses. The three explicit local providers may target private or loopback addresses, but still reject reserved or unsafe ranges.

This is a preflight DNS policy. The Worker/API host separately composes the `HttpClient` transport, which does not pin the resolved address.

## Request, response, and failure handling

Before generation, the client reads model limits from Ollama `POST /api/show` or compatible `GET /v1/models` metadata. It caches the result briefly by provider, endpoint, and model.

Inference requests acquire the shared SQLite-data-directory admission gate. API and Worker processes therefore run one inference request at a time, with a one-second idle interval after each request. The gate stores no prompt content. Its exclusive file handle is released automatically if a process exits.

The client uses metadata only for the exact configured model. Missing, unavailable, unsafe, or unrecognized metadata falls back to 245,760 input and 16,384 output tokens.

The client honors provider-published output maximums; there is no fixed application ceiling. A published shared-context limit bounds input and output. Each request is further limited to the context remaining after the estimated prompt and safety reserve.

Each call uses the shared application [`LlmPromptTokenEstimator`](../../../NocIfc.Application/Abstractions/Llm/LlmPromptTokenEstimator.md). It uses model-aware offline tokenization with an 8% margin and a 25% legacy fallback. The adapter clamps the task's output ceiling, rejects input above the model limit, and reserves output plus a safety margin when input and output share a context window.

Native Ollama receives a per-request `num_ctx` sized for the prompt, output, and margin.

Requests require an endpoint, model name, at least one message, positive `maxTokens`, and a positive timeout. OpenAI-compatible protocols use `max_tokens`. Native Ollama uses `options.num_predict` and `stream:false`. The client sends an optional API key as Bearer authorization.

The cumulative inference timeout counts provider-call time across output continuations. It does not count time waiting for the shared gate. Model-limit metadata discovery has a separate short timeout.

Responses are capped at 1 MiB and parsed according to the selected provider. Empty output is a failure.

For vLLM, the client sends the effective shared or per-brief reasoning setting as `chat_template_kwargs.enable_thinking` when the setting is explicitly true or false. A null setting omits the field. A per-brief setting overrides the shared mode. For Global Brief, Qwen3.8 mapping/reduction defaults reasoning off only when both settings inherit. Explicit choices also apply to final synthesis.

When a response ends at the output-token limit, the adapter makes up to eight bounded continuation requests and joins non-repeated segments. It reports success only after a continuation completes normally. No progress, timeout, context exhaustion, or reaching the continuation cap returns failure with partial text and the limit reason. Regional Grid labels unresolved partial text. Other LLM callers reject it.

Provider HTTP errors, DNS/connection errors, timeouts, empty output, malformed JSON/protocol responses, and unexpected failures become `LlmChatCompletionResult(false, ..., safeMessage)`. The result does not expose exception details.

When available, the result retains `finish_reason`; native Ollama uses `done_reason`. A successful stitched response carries the final segment's finish reason. A response that remains truncated preserves the output-limit reason and partial text for caller-specific failure handling.

Usage parsing returns prompt, completion, and total counts; optional reasoning-token counts from compatible usage details; and cached-prompt counts. For native Ollama, prompt/evaluation counts are combined when available.

Caller cancellation is distinguished from timeout and is not converted into a normal provider failure. Structured request logs include estimated and provider-reported token counts, queue wait, duration, and finish reason. Logs do not include prompt, response, or reasoning text.

The adapter obtains each inference lease from [`ILlmRequestAdmissionGate`](ILlmRequestAdmissionGate.md), implemented by [`SharedFileLlmRequestAdmissionGate`](SharedFileLlmRequestAdmissionGate.md). `TestAsync` uses a fixed `CONNECTION_OK` prompt and a 30-second timeout. It limits echoed model output to 240 characters and reports the effective model limits.

The API and Worker expose `CachedLlmChatCompletionClient` as the chat port around this provider client; `GetModelTokenLimitsAsync` and `TestAsync` remain uncached. See [LLM Pipeline](../../../../architecture/LLM_PIPELINE.md) for cache lifetime, completeness, and key behavior.

## Callers

The API host uses this for saved-configuration connection tests; the Worker uses it for scheduled brief/report generation. [`LlmConnectionTestCommands`](../../../NocIfc.Application/Features/Settings/LlmConnectionTestCommands.md) supplies validation and UI result mapping. [LLM operations](../../../../operations/OPERATIONS_REFERENCE.md) documents supported providers and endpoint setup.
