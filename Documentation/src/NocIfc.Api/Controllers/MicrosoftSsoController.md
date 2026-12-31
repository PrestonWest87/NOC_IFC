# `MicrosoftSsoController`

**Source:** [`src/NocIfc.Api/Controllers/MicrosoftSsoController.cs`](../../../../src/NocIfc.Api/Controllers/MicrosoftSsoController.cs)

Provides the public Microsoft sign-in capability check, start, exchange, and account-link routes under `/api/v1/auth/microsoft`.

| Route | Behavior |
|---|---|
| `GET /status` | Returns whether Microsoft sign-in is enabled. |
| `GET /start` | Applies the `login` rate limit. Returns `503` when disabled; otherwise starts the configured OpenID Connect challenge. |
| `POST /exchange` | Applies the `login` rate limit, reads the browser-binding cookie derived from the supplied handoff code, and requests a session for an already-linked identity. |
| `POST /link` | Applies the `login` rate limit and confirms an unlinked Microsoft identity against an existing NOC username and password. |

Exchange and link return `400` with generic flow errors when the code is invalid, expired, already consumed, bound to another browser, or cannot complete the account operation. On success, the controller deletes the handoff cookie and returns the same user/session-token response as local login. The [request contracts](../Contracts/MicrosoftSsoContracts.md), [`MicrosoftSsoService`](../../NocIfc.Application/Features/Identity/MicrosoftSsoService.md), and [API flow](../../../reference/API.md#microsoft-entra-sign-in) define the remaining rules.
