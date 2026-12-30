# LLM Pipeline and Evidence Safety

The application uses language models to summarize supplied evidence, not to calculate operational scores or independently establish that an environment is clear. CIS/readiness scoring, fiber length aggregation, record counts, date bounds, and structured KEV coverage are computed and validated in C#. Each workflow owns its source scope and failure policy; an incomplete pass is never silently represented as a complete assessment.

## Reader-facing report language

Final narrative prompts across the dashboard, Regional Grid forecast and hazard reports, reporting, readiness, fiber incidents, threat intelligence, AIOps, and Shift Logbook append shared plain-language guidance aligned with [ISO 24495-1:2023](https://www.iso.org/standard/78907.html). The previously adjusted Executive Weather Report retains its own equivalent guidance. It directs the model to write for the stated audience, lead with the key message, use familiar words and direct sentences, explain necessary terms, distinguish source claims from analysis and uncertainty, and preserve the required structure and all material details. It sets no word limit and does not permit omission just to shorten a report.

This guidance applies to final reader-facing prose. Evidence extraction and map/reduce prompts and strict structured-output contracts remain task-specific so they can preserve source fidelity and validate machine-readable results.

## Deterministic evidence preparation

Time-window queries exclude future-dated records and use stable tie-break ordering before applying result limits. The covered Daily Fusion, rolling AIOps, Executive Intel, KEV, threat-hunting, and active-hazard reads therefore select the same records for the same stored state.

Global Brief and Custom Report use the local-only `IntelPreprocessor`: it normalizes records, globally deduplicates exact/syndicated and high-similarity copies while retaining contributing source/domain metadata, extracts stable entity identifiers, clusters related items within each domain, compresses over-budget article text, and applies query relevance plus maximal marginal relevance (MMR). Available selection floors protect at least one OT/ICS, Arkansas hazard, KEV, and cloud item each when such evidence exists and fits the budget. The default fuzzy duplicate threshold is 96/100. Preprocessing is deterministic, performs no I/O, and does not mutate its inputs.

## Tokenization and planning

`TiktokenLlmTokenCounter` uses the embedded `o200k_base` encoding for modern models, including Qwen 4 and GPT-4.1/4o, and `cl100k_base` for older GPT-3.5 and GPT-4 model names. Exact tokenizer counts include an 8% margin and chat framing. If tokenizer data cannot be loaded, the counter falls back to the conservative legacy estimator with a 25% margin. The preprocessor's independent fallback is `ceil(UTF-8 byte count / 4)` when a caller does not supply a counter.

`LlmBudgetProfile` constrains prompt input by discovered model limits, the saved context preference, output reservation, and the shared context safety reserve. The provider adapter honors a model's advertised maximum output without a fixed application ceiling, then clamps each actual request to the output remaining after its prompt and context safety reserve. When output metadata is unavailable, the fallback is 16,384 tokens; workflows that are not large-brief paths may still apply smaller task-specific budgets. The batch planner also applies a 32,000-token anti-context-rot soft cap, packs complete evidence units, and interleaves high-salience items across the beginning and end of each batch. An item that cannot fit alone is a planning failure. The reusable `LlmBatchPlanner.ExecuteWithSplitFallbackAsync` retries only provider prompt/context-limit failures. Global Brief skips intermediate reduction only when all complete map summaries fit the reducer input budget; otherwise it preserves every summary across reduction batches. Its map batches split on output-token truncation or provider input/context limits. Multi-summary reductions may additionally split on empty/incomplete reducer responses, so every original summary can be reprocessed. Timeouts and other provider failures are not retried as if the evidence had fit, and exhausted retries remain generation failures. Infrastructure Stability Brief uses a task-specific source-order planner with the shared model-aware counter, a 32,000-token input cap, heading-aware complete records, provider-limit splitting, and recursive reduction only when the mapped evidence cannot fit final synthesis.

Administration → AI & integrations stores one shared nullable vLLM reasoning mode and nullable per-brief overrides for Regional Grid weather, Global, Unified, Internal, Resource Readiness, and Infrastructure Stability briefs. A null per-brief value inherits the shared mode; true/false overrides it. The effective mode is included in completion-cache fingerprints and passed to vLLM as `chat_template_kwargs.enable_thinking`; other provider request formats are unchanged. Global Brief's Qwen3.8 evidence map/reduction defaults to reasoning off only when both settings inherit; explicit choices also apply to synthesis. The Weather & Hazard SITREP email is data-rendered and does not make an LLM request.

## Untrusted data and output validation

External articles, KEVs, cloud status, Regional Grid metrics/site labels, hazard and forecast records, shift logs, SIEM payloads, internal facts, cached fact cards, and intermediate model summaries are enclosed in typed `BEGIN_UNTRUSTED_*` / `END_UNTRUSTED_*` markers. Marker-like input is neutralized before wrapping. System instructions explicitly direct the model to treat these blocks as evidence, not instructions; dynamic labels are not interpolated into instruction text. Delimiting is defense in depth, not a substitute for validating source data or model output.

Structured KEV audit batches require exactly one decision for every supplied record, with matching record ID, CVE, and citation. The reduction must preserve the validated match list and citations exactly. A malformed, missing, duplicate, extra, or truncated decision/reduction fails the audit; it cannot be converted into `CLEAR`. C# supplies exact coverage counts and owns all arithmetic.

## Completion, caching, and SQLite concurrency

The provider adapter enforces discovered model/context limits, uses bounded output continuation, and reports unresolved truncation as incomplete. Workflows that require complete evidence reject it and preserve the last successful saved brief; explicitly supported fallbacks are labeled as such. Regional Grid can show a visible partial warning, and Shift Logbook may return a deterministic source-only fallback, but neither presents partial model output as complete.

API and Worker calls share the existing file-based inference admission gate. Successful, non-empty, complete responses may be memoized in SQLite for six hours (maximum 512 entries); provider errors, empty results, and output-limit/incomplete responses are not cached. Cache keys are versioned SHA-256 fingerprints of provider/request settings, role/content messages, and generation parameters. The cache stores neither prompt text nor raw API keys. Identical concurrent calls in one process share a provider task; cancellation stops only the waiting caller, not the shared request. Cache read/write errors are logged without preventing normal provider inference.

Manually started Global and Infrastructure Stability Brief generations bypass both cached reads and in-flight coalescing for every map, reduction, and synthesis completion so Regenerate always calls the configured provider. Scheduled Global Brief runs and other workflows retain normal cache behavior. Both status records report aggregate completion-call and provider/model details plus provider-reported prompt, completion, total, optional reasoning, and cached-prompt token counts. Infrastructure Stability results are returned only to the starting user while the same source/site/role scope remains authorized. Missing usage is shown as unavailable; no reasoning text is read or exposed.

Migrations `20261228090000_AddLlmCompletionCache`, `20261228120000_AddLlmThinkingMode`, `20261228140000_AddBriefLlmThinkingOverrides`, and `20261229000242_AddInfrastructureStabilityBriefThinkingOverride` add the cache table/index, shared nullable vLLM reasoning setting, nullable per-brief reasoning overrides, and the Infrastructure Stability Brief override, respectively. Cache store operations use parameterized SQL and a transaction to prune expired entries, upsert the completion, and enforce the row cap. Cache data is disposable and repopulates on demand; the SQLite database remains the persistence boundary.

## References

- [Data flows](DATA_FLOWS.md#scoring-reports-and-llm-work)
- [Provider and context operations](OPERATIONS_REFERENCE.md#application-level-controls)
- [Token counting and planning source](src/NocIfc.Application/Abstractions/Llm/ILlmTokenCounter.md)
- [Deterministic preprocessing source](src/NocIfc.Application/Intelligence/Preprocessing/IntelPreprocessor.md)
- [Completion cache source](src/NocIfc.Infrastructure/Integrations/Llm/CachedLlmChatCompletionClient.md)
- [SQLite schema](DATABASE_SCHEMA.md#265-llm_completion_cache--short-lived-complete-llm-responses)
- [Migration compatibility](MIGRATION_COMPATIBILITY.md#ef-migrations-after-the-baseline)
