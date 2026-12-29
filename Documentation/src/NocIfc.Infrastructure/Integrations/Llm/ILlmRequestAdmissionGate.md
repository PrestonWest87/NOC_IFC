# `ILlmRequestAdmissionGate`

**Source:** [`src/NocIfc.Infrastructure/Integrations/Llm/ILlmRequestAdmissionGate.cs`](../../../../../src/NocIfc.Infrastructure/Integrations/Llm/ILlmRequestAdmissionGate.cs)

## Contract

The provider adapter acquires an asynchronous lease immediately before each inference HTTP request and holds it through response reading. The caller must dispose the returned lease on success, provider failure, timeout, or cancellation. Model-metadata discovery does not acquire an inference lease.

[`SharedFileLlmRequestAdmissionGate`](SharedFileLlmRequestAdmissionGate.md) coordinates the API and Worker through their shared SQLite data directory; it does not depend on vLLM server configuration.
