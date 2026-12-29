# `UnifiedBriefGenerationCommands`

**Source:** [`src/NocIfc.Application/Features/Dashboard/UnifiedBriefGenerationCommands.cs`](../../../../../src/NocIfc.Application/Features/Dashboard/UnifiedBriefGenerationCommands.cs)

## Purpose

Generates and persists the Unified cyber/physical/internal risk brief with provider-aware LLM map/reduce.

## Pipeline

It loads the Global Cyber/Physical/Overall and latest Internal CIS assessments plus recent CISA KEVs, hazards, and up to 20 cloud incidents (excluding planned maintenance); bounds source counts and text by the configured context preference and discovered model limits; then maps/reduces cyber and physical evidence separately. Source records, internal facts, and intermediate map output are marked as untrusted evidence. Unavailable metadata falls back to 245,760 input/16,384 output tokens. The saved Unified Brief vLLM reasoning override (null inherits the shared mode) is applied to every stage, and each call requests the provider maximum output bounded by its remaining context. Output-limit continuations are stitched by the shared adapter. The deterministic Unified score is the more severe available Global/Internal score, while missing/stale components mark it partial rather than zero. The model receives qualitative risk-posture labels only; raw CIS component scores, applied settings, and source-sync diagnostics are neither passed to synthesis nor appended to the saved brief. The internal assessment still validates generated level claims. Any failed/empty batch stops generation before synthesis/save. Internal asset correlations and deduplicated CVEs are included in final synthesis; a BLUF can replace the executive summary. The saved brief includes explicit OSINT/AI-generated disclaimers and is written only after complete output is validated. Emoji characters are removed before persistence; dashboard reads also sanitize legacy saved text.

Progress callbacks report stages and counts. API state/polling is handled by `DashboardBriefGenerationState`; this use case does not own HTTP response shapes.
