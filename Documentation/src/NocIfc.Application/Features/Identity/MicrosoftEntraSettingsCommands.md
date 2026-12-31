# `MicrosoftEntraSettingsCommands`

**Source:** [`src/NocIfc.Application/Features/Identity/MicrosoftEntraSettingsCommands.cs`](../../../../../src/NocIfc.Application/Features/Identity/MicrosoftEntraSettingsCommands.cs)

Coordinates reads and writes for Microsoft Entra settings. A saved database override takes precedence over environment settings. `GetAsync` returns only public settings fields, identifies the source, indicates whether a secret is configured, and compares effective settings with the API's startup snapshot to calculate `RestartRequired`.

`SaveAsync` supports three secret choices: a nonblank new secret replaces the selected saved/environment secret; a blank value keeps the currently selected secret; `ClearClientSecret` explicitly removes it. `UseEnvironmentSettings` deletes the database override. The command checks field lengths and rejects a request that both supplies and clears a secret, then uses [`MicrosoftEntraConfiguration`](MicrosoftEntraConfiguration.md) for semantic validation before saving.

The command never returns the secret value. The SQLite implementation stores database overrides in the shared application database; the secret is not field-encrypted. See [`IMicrosoftEntraSettingsStore`](../../Abstractions/Identity/IMicrosoftEntraSettingsStore.md) and the [API settings routes](../../../../reference/API.md#microsoft-entra-sign-in).
