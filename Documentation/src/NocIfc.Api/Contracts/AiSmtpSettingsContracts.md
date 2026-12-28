# `NocIfc.Api/Contracts/AiSmtpSettingsContracts.cs`

**Source:** [`src/NocIfc.Api/Contracts/AiSmtpSettingsContracts.cs`](../../../../src/NocIfc.Api/Contracts/AiSmtpSettingsContracts.cs)

## LLM/SMTP settings transport

`AiSmtpSettingsUpdateRequest` allows a fixed set of LLM and SMTP properties through extension data; it records provided-field presence so partial updates and explicit nulls remain distinguishable. String, boolean, and integer JSON kinds are checked here; provider, port, context-window, and recipient validation live in `AiSmtpSettingsCommands`. `llm_enable_thinking` accepts `true`, `false`, or `null` for the shared vLLM mode. The nullable per-brief `*_enable_thinking` fields use null to inherit that shared mode and true/false to override it.

`AiSmtpSettingsResponse` returns LLM/SMTP non-secret values and only `*_configured` booleans for LLM API key, and SMTP password. `TestEmailRequest` and `LlmConnectionTestRequest` reject unmapped JSON; the latter defaults provider to OpenAI-compatible and model to `gpt-4o-mini`, accepts the optional thinking override, then maps to the application test input. Raw credential values must never be added to response DTOs.
