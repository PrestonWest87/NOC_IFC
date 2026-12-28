# `NocIfc.Infrastructure/Persistence/Sqlite/SqliteAiSmtpSettingsStore.cs`

**Source:** [`src/NocIfc.Infrastructure/Persistence/Sqlite/SqliteAiSmtpSettingsStore.cs`](../../../../../src/NocIfc.Infrastructure/Persistence/Sqlite/SqliteAiSmtpSettingsStore.cs)

## Read behavior and secret masking

Implements `IAiSmtpSettingsStore` for LLM and outbound-email settings in `system_config`. `GetAsync` returns the selected LLM provider/model/endpoint, nullable `llm_enable_thinking` override, and SMTP relay metadata but returns only booleans for whether the API key and SMTP password exist. It never includes the secret values in `AiSmtpSettings`.

`GetSavedLlmApiKeyForProviderAsync` is a narrow internal read used by the command to reuse a stored key only for its saved provider. It does not expose a key to the UI.

## Save semantics

`SaveAsync` initializes `system_config` with shared defaults if absent, then applies only entries listed in `ProvidedFields` within one transaction. Explicit `null` in a provided field writes SQL NULL; omitted fields remain unchanged. In particular, NULL `llm_enable_thinking` means the vLLM provider default. Changing `llm_provider` clears `llm_api_key` unless the same update explicitly includes a replacement key, preventing key reuse across providers. The store does not itself call provider endpoints or send email.

## Related code

- [`AiSmtpSettingsCommands`](../../../NocIfc.Application/Features/Settings/AiSmtpSettingsCommands.md) validates and controls partial/secret behavior.
- [`ProviderAwareLlmClient`](../../Integrations/Llm/ProviderAwareLlmClient.md) implements connection tests and chat requests.
- [`SqliteEmailSender`](../../Email/SqliteEmailSender.md) reads the active sender profile when delivering.
