# `GlobalBriefGenerationCommands`

**Source:** [`src/NocIfc.Application/Features/Dashboard/GlobalBriefGenerationCommands.cs`](../../../../../src/NocIfc.Application/Features/Dashboard/GlobalBriefGenerationCommands.cs)

## Purpose

Builds an executive overview from supplied geopolitical/OSINT, cyber, IT/cloud, critical-sector, physical-crime, and regional-weather data.

## Pipeline and output

Before map generation, the command sends bounded article, KEV, cloud, regional-hazard, and crime records through [`IntelPreprocessor`](../../Intelligence/Preprocessing/IntelPreprocessor.md).

The preprocessor:

- deduplicates records across domains while retaining their domains and source provenance;
- extracts entity tags and clusters records by domain;
- compresses source text only when it exceeds the budget;
- applies token-bounded MMR selection, with floors for OT/ICS, Arkansas hazards, KEVs, and cloud items when evidence is available and fits.

The map receives typed, untrusted fact cards and coverage counts for input, deduplicated, selected, and omitted records. An omitted or removed record is unknown; it is not evidence that no event occurred.

### Input limits and fields

The command loads:

- up to 500 of the latest RSS/OSINT article records from the previous 24 hours, regardless of app-assigned score or status;
- up to 300 stored CISA KEVs;
- up to 30 non-maintenance cloud-status items updated in the previous day;
- up to 100 active, effective, and unexpired regional-hazard rows;
- up to 50 recent crime records.

Article IDs, derived geography labels, and app priority bands are not passed as source evidence. CISA entries retain their supplied date, description, required action, and due date. Cloud records retain provider/service, stored resolution state, source status code, update time, title, and description.

Crime input covers the previous 24 hours and a 10-mile stored-distance radius. It retains the source title/category, severity, timestamp, and distance. This differs from the Global CIS score's narrower one-mile crime input.

The brief includes Arkansas and configured border-scope hazards. It retains the source event, severity, affected area, description, record update/last-seen times, message type/references, and supplied event times. Active regional alerts are not excluded only because their source issue/update time is more than 24 hours old.

### Prompt construction and model limits

Map batches include each article's title, publisher, publication date, category, and bounded content. If full content is unavailable or too short, the command uses the stored summary.

Before prompt construction, long article bodies are reduced to extractive excerpts of up to 700 characters. The command selects excerpts using title overlap and high-signal evidence terms. All loaded article records remain in scope. The model is told that details omitted from an excerpt are unknown, not denied by the source.

KEV, cloud-status, and weather descriptions also have per-field limits. The prompt still retains CVE/action, provider/service/state, alert times, coverage, and CAP-reference fields. It excludes app-assigned score bands and derived US/global labels.

The saved Admin AI context-window setting and discovered model input/output/context limits bound the map, reduction, and synthesis stages separately. Each stage requests the provider-reported maximum output, or 16,384 tokens when no output limit is available. The adapter clamps each request to the prompt's remaining context and safety margin.

The shared conservative [`LlmPromptTokenEstimator`](../../Abstractions/Llm/LlmPromptTokenEstimator.md) supports provider request enforcement and Global Brief batching. The batcher estimates prompt size and caps each batch at 64 records.

Map batches are split and retried when provider input/context/output limits or HTTP 413 responses require it. Retries do not drop records. A request timeout fails once; it does not recursively resend the same evidence.

Reduction batches are capped at 40,960 estimated prompt tokens, even when the discovered model limit is higher. Provider-limit or empty/incomplete responses split and retry multi-summary batches without dropping summaries. Timeouts fail directly. An unfit single summary or exhausted split depth fails closed. Reduction batches do not truncate complete map outputs. Final synthesis is rejected rather than trimming an oversized complete evidence digest.

When model metadata is unavailable, the command uses a fallback of 245,760 input and 16,384 output tokens. The unset task input preference remains 128,000 tokens. The shared provider adapter stitches output-limit continuations up to its configured bound.

Cyber/geopolitical/IT/sector evidence and physical-crime/weather evidence use separate reduction prompts. The physical pass preserves its own dates, severity, areas, and record fields.

### Progress and final output

Progress reports batch/item/token estimates, elapsed time, and aggregated provider usage when available. Manual generations bypass the completion cache. The command returns sanitized stage/batch failure details.

Synthesis uses a fixed executive structure: geopolitical developments, cyber, IT/cloud, OT/ICS/SCADA, Oil & Gas, electric power, physical crime, and regional weather. The target expands to about 1,000–1,500 words when evidence supports it; sparse inputs are not padded. The command validates required sections before saving. An incomplete report leaves the previous successful brief in place.

The prompts prohibit outside knowledge, unsupported sector assignments, impact/intent/cause inference, and generated recommendations. Empty sections describe the lack of matching supplied records, not the absence of real-world events. The brief includes source-stated guidance only when present.

The brief is an external/global and regional summary, not an internal asset correlation. The calculated Global CIS assessment is used only to reject a conflicting named level. The brief does not include a CIS score block, applied settings, or source-sync diagnostics.

On failure, the command returns sanitized provider errors and emits progress to the caller. Before saving a successful report, it removes emoji. Dashboard reads also sanitize older saved content.

The saved Global Brief vLLM reasoning override is used for every stage; null inherits the shared reasoning mode. For Qwen3.8, evidence mapping/reduction default to disabled only when both global and brief settings inherit; explicit enable/disable choices also apply to final synthesis.

Manually started runs bypass the response cache for every completion. Scheduled runs keep normal cache behavior.

Aggregate status usage includes provider/model, completion-call count, provider-reported prompt/completion/total tokens, optional reasoning/cached-prompt counts, cache-bypass state, and last finish reason. The command does not infer missing usage or return reasoning text.
