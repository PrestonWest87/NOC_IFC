# `NocIfc.Api/Controllers/LlmController.cs`

**Source:** [`src/NocIfc.Api/Controllers/LlmController.cs`](../../../../src/NocIfc.Api/Controllers/LlmController.cs)

## LLM endpoints

Base route `/api/v1/llm`.

- `POST /test-connection` requires Settings & Admin page, AI & SMTP tab, and built-in administrator. It passes the selected provider/endpoint/model to `LlmConnectionTestCommands`; response uses provider-safe connection test details.
- `POST /executive-weather-brief` requires Regional Grid page, Executive Dash tab, and `Action: Generate Reports`. It rejects missing body/invalid analytics with 422, invokes `ExecutiveWeatherBriefCommands`, and ensures empty output becomes a stable user-facing failure string.

Provider protocol, endpoint safety, response bounds, and timeouts are implemented in `ProviderAwareLlmClient`; this controller never calls a model endpoint directly. See [LLM API](../../../API.md) and [provider operations](../../../OPERATIONS_REFERENCE.md).
