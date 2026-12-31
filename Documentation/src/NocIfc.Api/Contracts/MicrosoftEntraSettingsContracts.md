# `MicrosoftEntraSettingsContracts`

**Source:** [`src/NocIfc.Api/Contracts/MicrosoftEntraSettingsContracts.cs`](../../../../src/NocIfc.Api/Contracts/MicrosoftEntraSettingsContracts.cs)

Defines the request and response for the administrator-managed Microsoft Entra sign-in settings.

`MicrosoftEntraSettingsUpdateRequest` accepts `enabled`, `tenant_id` (up to 64 characters), `client_id` (64), `client_secret` (4,096), `callback_uri` (2,048), `clear_client_secret`, and `use_environment_settings`. `ToUpdate` maps these fields to the application command; the command validates GUIDs, URI rules, completeness, and secret-preservation behavior.

`MicrosoftEntraSettingsResponse` returns the enabled state, tenant and client IDs, callback URI, whether a secret is configured, the active source (`environment` or `database`), and whether an API restart is required. It never returns the secret value. See [Microsoft Entra sign-in](../../../reference/API.md#microsoft-entra-sign-in).
