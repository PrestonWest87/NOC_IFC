# `DailyFusionCommands`

**Source:** [`src/NocIfc.Application/Features/Reporting/DailyFusionCommands.cs`](../../../../../src/NocIfc.Application/Features/Reporting/DailyFusionCommands.cs)

## Purpose

Generates and stores the previous Chicago calendar day's Daily Fusion report.

## Flow

The command requires enabled AI, computes prior-day Central boundaries as UTC (including DST), loads bounded cyber/KEV/hazard/cloud inputs, and summarizes each domain through provider-aware map/reduce. Source records, domain fact cards, and intermediate map outputs are delimited as untrusted data. Task budgets and evidence chunk sizes use discovered model limits, with 245,760 input/16,384 output fallback; output-limit continuations are stitched by the shared adapter. Every required evidence batch must complete or the command returns failure without saving. It synthesizes the final Markdown report; if only final synthesis is empty/failed it uses the complete domain summaries as a deterministic fallback, then emoji-strips the final content and upserts by local report date.
