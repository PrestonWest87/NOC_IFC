# `UnifiedBriefGenerationCommands`

**Source:** [`src/NocIfc.Application/Features/Dashboard/UnifiedBriefGenerationCommands.cs`](../../../../../src/NocIfc.Application/Features/Dashboard/UnifiedBriefGenerationCommands.cs)

## Purpose

Generates and persists the Unified cyber/physical/internal risk brief with provider-aware LLM map/reduce.

## Pipeline

### Evidence and model flow

The command loads the Global Cyber, Physical, and Overall assessments, the latest Internal CIS assessment, recent CISA KEVs and hazards, and up to 20 cloud incidents. It excludes planned maintenance. Source counts and text are bounded by the configured context preference and discovered model limits. Cyber and physical evidence use separate map/reduce passes.

Source records, internal facts, and intermediate map output are marked as untrusted evidence. If model metadata is unavailable, the command uses 245,760 input and 16,384 output tokens. Each stage applies the saved Unified Brief vLLM reasoning override; null inherits the shared mode. Each call requests the provider's maximum output, bounded by the remaining context. The shared adapter stitches output-limit continuations.

### Scoring and output

The deterministic Unified score is the more severe available Global or Internal score. Missing or stale components make the result partial; they are not treated as zero.

The model receives qualitative risk-posture labels only. Raw CIS component scores, applied settings, and source-sync diagnostics are not sent to synthesis or added to the saved brief. The internal assessment still validates generated level claims.

Any failed or empty batch stops generation before synthesis and save. Final synthesis includes internal asset correlations and deduplicated CVEs. A BLUF may replace the executive summary.

The saved brief includes explicit OSINT/AI-generated disclaimers. The command validates the complete output before saving it. It removes emoji before persistence, and dashboard reads sanitize older saved text.

Progress callbacks report stages and counts. API state/polling is handled by `DashboardBriefGenerationState`; this use case does not own HTTP response shapes.
