# `LlmBudgetProfile`

**Source:** [`src/NocIfc.Application/Abstractions/Llm/LlmBudgetProfile.cs`](../../../../../src/NocIfc.Application/Abstractions/Llm/LlmBudgetProfile.cs)

## Purpose

Represents the input capacity available to one LLM planning stage.

## Budget rules

`FromModelLimits` combines discovered input/context limits, the configured context preference (or the shared default when unset), a caller-supplied output reservation, and the shared context safety reserve. `HardInputCapTokens` is the minimum discovered/configured capacity minus output and safety reservations; `SinglePassInputCapTokens` additionally applies the default 32,000-token context-rot soft cap. `Validate` rejects invalid limits/reservations before planning.
