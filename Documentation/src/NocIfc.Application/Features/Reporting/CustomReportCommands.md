# `CustomReportCommands`

**Source:** [`src/NocIfc.Application/Features/Reporting/CustomReportCommands.cs`](../../../../../src/NocIfc.Application/Features/Reporting/CustomReportCommands.cs)

## Purpose

Generates an asynchronous source-grounded intelligence report from selected articles or bounded target search.

## Input and analysis flow

Target, lookback (1–30 days), article IDs (at most 100 positive IDs), objective (4,000 chars), and analyst (120 chars) are validated. Search input is parsed by `ThreatHuntingQueries`; selected IDs use `ThreatArticleQueries`. Empty evidence or disabled AI returns a failed result. Evidence is split using the configured context preference and discovered model input/output/context limits (245,760 input/16,384 output fallback), mapped into source-backed facts, and reduced into an analytic report. The shared provider adapter stitches output-limit continuations; any failed or incomplete evidence batch aborts generation rather than reducing only the successful subset.

## Output and failure behavior

Provider-specific settings and API keys are loaded from the saved profile; calls use bounded token/timeout settings. Empty/warning/no-threat-noise output is rejected. Successful output is emoji-stripped before it receives Central-time metadata and progress stages; this command returns content but does not persist it. The API state holder owns progress/result lifetime.
