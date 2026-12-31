# `IMicrosoftEntraSettingsStore`

**Source:** [`src/NocIfc.Application/Abstractions/Identity/IMicrosoftEntraSettingsStore.cs`](../../../../../src/NocIfc.Application/Abstractions/Identity/IMicrosoftEntraSettingsStore.cs)

Persistence port for the administrator-managed Microsoft Entra configuration. `GetAsync` returns the database override or `null` when the API should use environment settings. `SaveAsync` stores a validated configuration. `ResetAsync` removes the override so the environment configuration is active again.

The application command owns validation and secret-preservation rules; this interface does not define a provider or guarantee encryption. The current SQLite implementation is [`SqliteMicrosoftEntraSettingsStore`](../../../NocIfc.Infrastructure/Persistence/Sqlite/SqliteMicrosoftEntraSettingsStore.md).
