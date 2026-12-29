# `ILlmTokenCounter`

**Source:** [`src/NocIfc.Application/Abstractions/Llm/ILlmTokenCounter.cs`](../../../../../src/NocIfc.Application/Abstractions/Llm/ILlmTokenCounter.cs)

## Purpose

Provider-neutral text and chat token-counting port used by budget planning, evidence preprocessing, and provider request enforcement.

## Contract

`CountTextTokens` accepts text and an optional model name. `CountChatTokens` counts a system/user exchange, including message framing. [`TiktokenLlmTokenCounter`](TiktokenLlmTokenCounter.md) is the offline implementation; callers can inject a deterministic counter for tests or other planning contexts. Counts are conservative estimates, not provider billing usage.
