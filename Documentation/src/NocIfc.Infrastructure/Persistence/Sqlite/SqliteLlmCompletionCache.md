# `SqliteLlmCompletionCache`

**Source:** [`src/NocIfc.Infrastructure/Persistence/Sqlite/SqliteLlmCompletionCache.cs`](../../../../../src/NocIfc.Infrastructure/Persistence/Sqlite/SqliteLlmCompletionCache.cs)

## Persistence contract

Implements [`ILlmCompletionCache`](../../../NocIfc.Application/Abstractions/Llm/ILlmCompletionCache.md) over `llm_completion_cache`. Reads return only unexpired entries. Writes validate bounded provider/model/content values, then use parameterized SQL in one transaction to prune expired rows, upsert the SHA-256-keyed result, and retain only the 512 newest entries.

The table stores completion content and finish reason, not prompt or API-key text. Cache failures are deliberately handled by the decorator, not this adapter; a cache error must not be interpreted as a provider result.
