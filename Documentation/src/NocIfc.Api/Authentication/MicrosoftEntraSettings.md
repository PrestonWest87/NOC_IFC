# `MicrosoftEntraSettings`

**Source:** [`src/NocIfc.Api/Authentication/MicrosoftEntraSettings.cs`](../../../../src/NocIfc.Api/Authentication/MicrosoftEntraSettings.cs)

Holds the validated Microsoft Entra configuration used by API authentication. The fixed callback path is `/api/v1/auth/microsoft/callback`; the SPA completes the flow at `/#/sso/callback`.

`FromConfiguration` reads the four `MICROSOFT_ENTRA_*` environment values and passes them through [`MicrosoftEntraConfiguration`](../../NocIfc.Application/Features/Identity/MicrosoftEntraConfiguration.md). If any environment value is set, configuration is treated as enabled and must be complete and valid. `FromStoredConfiguration` applies the same validation to the database-selected configuration. `ToConfiguration` returns the application model.

`TryGetIdentity` accepts only an enabled configuration and a principal with GUID `tid` and `oid` claims whose tenant ID matches the configured tenant. It returns normalized lowercase GUIDs for identity lookup. It does not match by email. `SetTokenEndpointRedirectUri` keeps the public callback URI in the authorization-code request behind a reverse proxy.

The API reads the effective settings at startup. See [Microsoft Entra sign-in](../../../reference/API.md#microsoft-entra-sign-in) for configuration precedence and routes.
