# `LlmBatchPlanner`

**Source:** [`src/NocIfc.Application/Abstractions/Llm/LlmBatchPlanner.cs`](../../../../../src/NocIfc.Application/Abstractions/Llm/LlmBatchPlanner.cs)

## Purpose

Plans complete evidence units against a validated [`LlmBudgetProfile`](LlmBudgetProfile.md), with an anti-context-rot single-pass cap.

## Behavior

`Plan` accounts for the system prompt, wrapper text, and chat framing. It returns one pass only when the complete prompt fits and the preferred item count is respected. Otherwise it packs units by descending size using deterministic best-fit placement, then orders each batch by salience with high-ranked items interleaved at both ends. An individual unit that cannot fit raises `LlmUnitTooLargeException`; evidence is never truncated by the planner.

`ShouldSkipReduce` permits a caller to use complete map outputs directly only when the entire final prompt fits. `ExecuteWithSplitFallbackAsync` recursively splits only provider prompt/context-limit failures, returns every terminal result, honors cancellation, and stops at the configured split-depth bound. Other failures are returned without retry.
