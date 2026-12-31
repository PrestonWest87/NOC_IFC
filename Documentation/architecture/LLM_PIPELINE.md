# LLM Pipeline and Evidence Safety

The application uses language models to summarize supplied evidence, not to calculate operational scores or independently establish that an environment is clear. CIS/readiness scoring, fiber length aggregation, record counts, date bounds, and structured KEV coverage are computed and validated in C#. Each workflow owns its source scope and failure policy; an incomplete pass is never silently represented as a complete assessment.

## Reader-facing report language

Final narrative prompts use shared plain-language guidance aligned with [ISO 24495-1:2023](https://www.iso.org/standard/78907.html). The guidance applies to dashboard, Regional Grid, reporting, readiness, fiber incident, threat intelligence, AIOps, and Shift Logbook narratives. The Executive Weather Report keeps equivalent guidance in its own prompt.

The guidance tells the model to write for the stated audience, lead with the key message, use familiar words and direct sentences, and explain necessary terms. It also requires the model to separate source claims from analysis and uncertainty, keep the required structure, and retain material details. It sets no word limit and does not allow the model to omit facts just to shorten a report.

This guidance applies to final reader-facing prose. Evidence extraction and map/reduce prompts and strict structured-output contracts remain task-specific so they can preserve source fidelity and validate machine-readable results.

## Deterministic evidence preparation

Time-window queries exclude future-dated records and use stable tie-break ordering before applying result limits. The covered Daily Fusion, rolling AIOps, Executive Intel, KEV, and active-hazard reads therefore select the same records for the same stored state.

Global Brief and Custom Report use the local-only `IntelPreprocessor`. It:

- normalizes records and removes exact, syndicated, and high-similarity duplicates while retaining source and domain metadata;
- extracts stable entity identifiers and groups related items within each domain;
- shortens article text when it exceeds the input budget;
- ranks items by query relevance and maximal marginal relevance (MMR).

When matching evidence exists and fits the budget, selection floors retain at least one OT/ICS, Arkansas hazard, KEV, and cloud item. The default fuzzy-duplicate threshold is 96/100. Preprocessing is deterministic, performs no I/O, and does not change its inputs.

## Tokenization and planning

`TiktokenLlmTokenCounter` uses the embedded `o200k_base` encoding for modern models, including Qwen 4 and GPT-4.1/4o, and `cl100k_base` for older GPT-3.5 and GPT-4 model names. Exact tokenizer counts include an 8% margin and chat framing. If tokenizer data cannot be loaded, the counter falls back to the conservative legacy estimator with a 25% margin. The preprocessor's independent fallback is `ceil(UTF-8 byte count / 4)` when a caller does not supply a counter.

`LlmBudgetProfile` limits prompt input using the model's discovered limits, the saved context preference, the reserved output, and a shared context safety margin. The provider adapter honors the model's advertised output maximum. It then limits each request to the output that remains after the prompt and safety margin. If the provider does not publish an output limit, the adapter uses 16,384 tokens. Some workflows use a smaller task-specific budget.

The batch planner also applies a soft 32,000-token limit. It keeps evidence units whole and spreads high-priority items across each batch. If one item cannot fit by itself, planning fails.

`LlmBatchPlanner.ExecuteWithSplitFallbackAsync` retries only provider errors that identify an input or context limit. Global Brief skips reduction only when all complete map summaries fit within the reducer input budget. Otherwise, it reduces every summary in batches. Map batches split when output is truncated or the provider reports an input/context limit. Multi-summary reduction batches may also split after an empty or incomplete response. This lets the workflow retry each original summary.

Timeouts and other provider failures are not treated as size errors. If retries are exhausted, generation fails. Infrastructure Stability Brief uses its own source-ordered planner. It uses the shared model-aware counter, the 32,000-token limit, complete records organized by heading, provider-limit splitting, and recursive reduction only when the mapped evidence cannot fit into final synthesis.

Administration → AI & integrations stores one shared nullable vLLM reasoning mode and nullable per-brief overrides for Regional Grid weather, Global, Unified, Internal, Resource Readiness, and Infrastructure Stability briefs. A null per-brief value inherits the shared mode; true/false overrides it. The effective mode is included in completion-cache fingerprints and passed to vLLM as `chat_template_kwargs.enable_thinking`; other provider request formats are unchanged. Global Brief's Qwen3.8 evidence map/reduction defaults to reasoning off only when both settings inherit; explicit choices also apply to synthesis. The Weather & Hazard SITREP email is data-rendered and does not make an LLM request.

## Untrusted data and output validation

Workflows mark external articles, KEVs, cloud status, Regional Grid data, hazards, forecasts, shift logs, AIOps facts, fiber incident facts, internal facts, cached fact cards, and intermediate summaries as untrusted input. They use typed `BEGIN_UNTRUSTED_*` / `END_UNTRUSTED_*` markers where needed.

Before wrapping, the system neutralizes input that looks like a marker. Instructions tell the model to treat marked content as evidence, not instructions. The system does not insert dynamic labels into instruction text. These markers add a safeguard; they do not replace validation of source data or model output.

Structured KEV audit batches require exactly one decision for every supplied record, with matching record ID, CVE, and citation. The reduction must preserve the validated match list and citations exactly. A malformed, missing, duplicate, extra, or truncated decision/reduction fails the audit; it cannot be converted into `CLEAR`. C# supplies exact coverage counts and owns all arithmetic.

## Completion, caching, and SQLite concurrency

The provider adapter enforces discovered model and context limits. It can continue output within a bounded limit and reports unresolved truncation as incomplete.

Workflows that require complete evidence reject incomplete output and keep the last successful saved brief. Supported fallbacks are labeled. Regional Grid can show a partial-result warning. Shift Logbook can return a deterministic source-only fallback. Neither presents partial model output as complete.

API and Worker calls share the existing file-based inference admission gate. Successful, non-empty, complete responses may be memoized in SQLite for six hours (maximum 512 entries); provider errors, empty results, and output-limit/incomplete responses are not cached. Cache keys are versioned SHA-256 fingerprints of provider/request settings, role/content messages, and generation parameters. The cache stores neither prompt text nor raw API keys. Identical concurrent calls in one process share a provider task; cancellation stops only the waiting caller, not the shared request. Cache read/write errors are logged without preventing normal provider inference.

Manually started Global and Infrastructure Stability Brief generations bypass both cached reads and in-flight coalescing for every map, reduction, and synthesis completion so Regenerate always calls the configured provider. Scheduled Global Brief runs and other workflows retain normal cache behavior. Both status records report aggregate completion-call and provider/model details plus provider-reported prompt, completion, total, optional reasoning, and cached-prompt token counts. Infrastructure Stability results are returned only to the starting user while the same source/site/role scope remains authorized. Missing usage is shown as unavailable; no reasoning text is read or exposed.

Migrations `20261228090000_AddLlmCompletionCache`, `20261228120000_AddLlmThinkingMode`, `20261228140000_AddBriefLlmThinkingOverrides`, and `20261229000242_AddInfrastructureStabilityBriefThinkingOverride` add the cache table/index, shared nullable vLLM reasoning setting, nullable per-brief reasoning overrides, and the Infrastructure Stability Brief override, respectively. Cache store operations use parameterized SQL and a transaction to prune expired entries, upsert the completion, and enforce the row cap. Cache data is disposable and repopulates on demand; the SQLite database remains the persistence boundary.

## References

- [Data flows](DATA_FLOWS.md#scoring-reports-and-llm-work)
- [Provider and context operations](../operations/OPERATIONS_REFERENCE.md#application-level-controls)
- [Token counting and planning source](../src/NocIfc.Application/Abstractions/Llm/ILlmTokenCounter.md)
- [Deterministic preprocessing source](../src/NocIfc.Application/Intelligence/Preprocessing/IntelPreprocessor.md)
- [Completion cache source](../src/NocIfc.Infrastructure/Integrations/Llm/CachedLlmChatCompletionClient.md)
- [SQLite schema](../reference/DATABASE_SCHEMA.md#265-llm_completion_cache--short-lived-complete-llm-responses)
- [Migration compatibility](../reference/MIGRATION_COMPATIBILITY.md#ef-migrations-after-the-baseline)
