# `MicrosoftSsoService`

**Source:** [`src/NocIfc.Application/Features/Identity/MicrosoftSsoService.cs`](../../../../../src/NocIfc.Application/Features/Identity/MicrosoftSsoService.cs)

Coordinates the short-lived handoff between Microsoft OpenID Connect and the NOC browser session. `BeginSignInAsync` validates and normalizes tenant/object GUIDs, creates independent random handoff and browser-binding tokens, stores only their SHA-256 hashes, and sets a five-minute expiry. The result tells the API whether the Microsoft identity needs a one-time link to a local account.

`ExchangeAsync` accepts only two 43-character URL-safe tokens, hashes them, and asks the store to atomically consume the matching flow and create a session for an active linked account. `LinkAsync` verifies an existing active NOC username/password, counts failed confirmations, and asks the store to link the identity and create the session atomically. A flow allows at most five failed link attempts. Email is not used to find or provision accounts.

After either operation, the service reloads the user. If the account is no longer available, it revokes the newly created session and returns no login result. See [`IMicrosoftSsoStore`](../../Abstractions/Identity/IMicrosoftSsoStore.md), [`SqliteMicrosoftSsoStore`](../../../NocIfc.Infrastructure/Persistence/Sqlite/SqliteMicrosoftSsoStore.md), and the [API flow](../../../../reference/API.md#microsoft-entra-sign-in).
