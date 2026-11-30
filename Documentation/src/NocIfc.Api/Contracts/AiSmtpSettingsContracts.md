# `NocIfc.Api/Contracts/AiSmtpSettingsContracts.cs`

**Source:** [`src/NocIfc.Api/Contracts/AiSmtpSettingsContracts.cs`](../../../../src/NocIfc.Api/Contracts/AiSmtpSettingsContracts.cs)

## LLM/SMTP settings transport

`AiSmtpSettingsUpdateRequest` allows a fixed set of LLM, SMTP, and Gmail properties through extension data; it records provided-field presence so partial updates and explicit nulls remain distinguishable. String, boolean, and integer JSON kinds are checked here; provider, port, context-window, and recipient validation live in `AiSmtpSettingsCommands`.

`AiSmtpSettingsResponse` returns LLM/SMTP non-secret values and only `*_configured` booleans for LLM API key, SMTP password, Gmail client ID/client secret/refresh token. `TestEmailRequest` and `LlmConnectionTestRequest` reject unmapped JSON; the latter defaults provider to OpenAI-compatible and model to `gpt-4o-mini`, then maps to the application test input. Raw credential values must never be added to response DTOs.
