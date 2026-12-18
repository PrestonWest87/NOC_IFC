# `UnifiedBriefGenerationCommands`

**Source:** [`src/NocIfc.Application/Features/Dashboard/UnifiedBriefGenerationCommands.cs`](../../../../../src/NocIfc.Application/Features/Dashboard/UnifiedBriefGenerationCommands.cs)

## Purpose

Generates and persists the Unified cyber/physical/internal risk brief with provider-aware LLM map/reduce.

## Pipeline

It loads Global Risk, latest Internal Risk, recent CISA KEVs, hazards, and cloud outages (planned-maintenance notices excluded, at most 20); bounds source counts and text by the configured context window; then maps/reduces cyber and physical evidence separately. Any failed/empty batch stops generation before synthesis/save. Internal asset correlations and deduplicated CVEs are included in final synthesis; a BLUF can replace the executive summary. The saved brief includes explicit OSINT/AI-generated disclaimers and is written only after complete output is validated.

Progress callbacks report stages and counts. API state/polling is handled by `DashboardBriefGenerationState`; this use case does not own HTTP response shapes.
