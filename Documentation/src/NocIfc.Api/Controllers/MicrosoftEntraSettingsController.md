# `MicrosoftEntraSettingsController`

**Source:** [`src/NocIfc.Api/Controllers/MicrosoftEntraSettingsController.cs`](../../../../src/NocIfc.Api/Controllers/MicrosoftEntraSettingsController.cs)

Exposes the Microsoft Entra sign-in settings for the Administration > Auth section.

| Route | Required permissions | Behavior |
|---|---|---|
| `GET /api/v1/settings/auth/microsoft` | `page.admin` and `tab.admin.auth` | Returns safe settings metadata. Adds `Cache-Control: no-store`; the client secret is never returned. |
| `POST /api/v1/admin/auth/microsoft` | `page.admin`, `tab.admin.auth`, and `settings.auth.manage` | Maps the request contract to the application command and returns the safe settings response. Application `ArgumentException` errors become `400` with a `detail` message. |

The response identifies the settings source and whether the running API needs a restart. See [`MicrosoftEntraSettingsCommands`](../../NocIfc.Application/Features/Identity/MicrosoftEntraSettingsCommands.md) and [Microsoft Entra sign-in](../../../reference/API.md#microsoft-entra-sign-in).
