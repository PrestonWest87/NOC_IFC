# `MicrosoftEntraConfiguration`

**Source:** [`src/NocIfc.Application/Features/Identity/MicrosoftEntraConfiguration.cs`](../../../../../src/NocIfc.Application/Features/Identity/MicrosoftEntraConfiguration.cs)

Validated application model for single-tenant Microsoft Entra settings. `Create` trims each value. When disabled, it returns the supplied values without requiring an active configuration. When enabled, it requires tenant ID, client ID, client secret, and callback URI together.

Enabled settings require GUID tenant and client IDs, a client secret no longer than 4,096 characters, and an absolute callback URI no longer than 2,048 characters. The URI must use HTTPS, except HTTP is allowed for a loopback development address; its path must be exactly `/api/v1/auth/microsoft/callback`, with no query, fragment, or user information. IDs are normalized to lowercase GUID text and the URI is stored in absolute form.

`MicrosoftEntraActiveConfiguration` distinguishes the API's startup configuration from a saved setting so the administration response can report whether a restart is needed. See [`MicrosoftEntraSettingsCommands`](MicrosoftEntraSettingsCommands.md) and [Microsoft Entra sign-in](../../../../reference/API.md#microsoft-entra-sign-in).
