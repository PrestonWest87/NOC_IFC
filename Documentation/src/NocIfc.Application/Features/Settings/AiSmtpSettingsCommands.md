# `AiSmtpSettingsCommands`

**Source:** [`src/NocIfc.Application/Features/Settings/AiSmtpSettingsCommands.cs`](../../../../../src/NocIfc.Application/Features/Settings/AiSmtpSettingsCommands.cs)

## Purpose

Validates and saves the LLM/SMTP configuration and sends a direct test message.

## Validation

`SaveAsync` accepts only known provided-field names, enforces text lengths, provider enums, SMTP port, context-window bounds, and boolean types before calling the store. `llm_enable_thinking` and the six per-brief thinking fields accept true/false/null, including `llm_infrastructure_stability_brief_enable_thinking`. Per-brief null inherits the shared value; explicit values override it. These choices affect vLLM requests only. Secret fields remain write-only in response DTOs; provider switching and key clearing are store behavior. `SendTestEmailAsync` validates exactly one recipient and sends a fixed plain-text test through the SMTP relay.
