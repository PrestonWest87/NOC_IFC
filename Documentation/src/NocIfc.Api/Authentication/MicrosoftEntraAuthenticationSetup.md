# `MicrosoftEntraAuthenticationSetup`

**Source:** [`src/NocIfc.Api/Authentication/MicrosoftEntraAuthenticationSetup.cs`](../../../../src/NocIfc.Api/Authentication/MicrosoftEntraAuthenticationSetup.cs)

Registers the optional Microsoft Entra OpenID Connect handlers used by the API. It registers the validated settings for every API instance, but adds the external cookie and OpenID Connect schemes only when sign-in is enabled.

The flow uses the configured tenant authority, authorization-code response, PKCE, and only the `openid` and `profile` scopes. It validates issuer and audience, requires HTTPS metadata, does not save tokens, and does not call the user-info endpoint. The external cookie expires after five minutes without sliding renewal. Correlation and nonce cookies are `HttpOnly`, `Secure`, and `SameSite=None`; the external handoff cookie is `HttpOnly`, `Secure`, and `SameSite=Strict`.

The handler uses the configured public callback URI for both the Microsoft authorization redirect and code exchange. It rejects identities whose `tid` and `oid` claims are not valid GUIDs or whose tenant does not match the configured tenant. After validation, it asks [`MicrosoftSsoService`](../../NocIfc.Application/Features/Identity/MicrosoftSsoService.md) to create a one-time handoff. The API returns the code through the SPA hash route and sends the matching browser-binding proof in a separate cookie. The callback response disables caching and referrers.

Remote failures and handoff errors return the same generic sign-in failure route. Request cancellation is rethrown. The frontend and API callback contract is in [Microsoft Entra sign-in](../../../reference/API.md#microsoft-entra-sign-in).
