# `ILlmCompletionCache`

**Source:** [`src/NocIfc.Application/Abstractions/Llm/ILlmCompletionCache.cs`](../../../../../src/NocIfc.Application/Abstractions/Llm/ILlmCompletionCache.cs)

## Contract

Defines read/write access to short-lived completed chat responses by a versioned SHA-256 fingerprint. `GetAsync` returns a response only while its expiry is later than the supplied UTC instant. `StoreAsync` receives the fingerprint, provider/model identity, completion text/finish reason, and creation/expiry instants; storage adapters enforce their own bounded, transactional persistence rules.

The interface does not accept prompts or credentials. The caller computes the fingerprint and the `CachedLlmChatCompletionClient` decides whether a provider result is complete enough to store.
