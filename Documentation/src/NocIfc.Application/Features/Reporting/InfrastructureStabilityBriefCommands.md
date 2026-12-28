# `InfrastructureStabilityBriefCommands`

**Source:** [`src/NocIfc.Application/Features/Reporting/InfrastructureStabilityBriefCommands.cs`](../../../../../src/NocIfc.Application/Features/Reporting/InfrastructureStabilityBriefCommands.cs)

## Purpose

Writes the Infrastructure Stability Brief for the Global Dashboards Infrastructure tab with the configured LLM. The brief is returned to the caller and not stored; the tab keeps it for the visit and exports it as a PDF.

## Contract

- `GenerateAsync(nowUtc)` returns `InfrastructureStabilityBrief(Brief, Error, ModelFailed)`:
  - AI disabled, or no samples in the last 30 Central days (from [`InfrastructureStabilityCommands.GetAsync`](InfrastructureStabilityCommands.md)): an `Error`, nothing sent to the model.
  - Otherwise one chat completion (temperature 0.2, at most half the clamped context window and 4,096 output tokens, 300-second timeout) with a fixed system prompt (Bottom Line, Area Assessment, Trend, Recommended Actions, and an AI-generated-content footer) and the facts below.
  - A failed or empty completion returns `ModelFailed` with the provider error.
- `BuildFacts(metrics, samples)` (public for tests): per metric, the 24-hour averages, every hourly sample in that window, and the daily averages, all in Central time and rounded to two decimals. Missing details read "not reported", and areas with no data are listed by name. At most four metrics of 24 hours plus 30 days, so there is no map-reduce.

## Consumers

`POST /dashboard/infrastructure-stability/brief` in [`DashboardController`](../../../NocIfc.Api/Controllers/DashboardController.md).
