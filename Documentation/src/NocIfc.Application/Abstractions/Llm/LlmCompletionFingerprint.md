# `LlmCompletionFingerprint`

**Source:** [`src/NocIfc.Application/Abstractions/Llm/LlmCompletionFingerprint.cs`](../../../../../src/NocIfc.Application/Abstractions/Llm/LlmCompletionFingerprint.cs)

## Purpose

Builds a versioned SHA-256 cache key for an exact chat request without retaining raw prompt text or API keys.

## Fingerprinted values

Length-prefixed values include normalized provider and endpoint, model, optional thinking mode, a one-way hash of the API key, temperature, output-token limit, message count, and each ordered role/content pair. Absolute endpoint URI user-info and fragment are removed before hashing. The final hexadecimal digest is suitable as the SQLite cache key; it does not expose the original request payload.
