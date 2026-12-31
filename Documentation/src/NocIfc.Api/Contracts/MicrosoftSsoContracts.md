# `MicrosoftSsoContracts`

**Source:** [`src/NocIfc.Api/Contracts/MicrosoftSsoContracts.cs`](../../../../src/NocIfc.Api/Contracts/MicrosoftSsoContracts.cs)

Defines the public request bodies for Microsoft sign-in completion.

`MicrosoftSsoExchangeRequest` requires a 43-character `code`. `MicrosoftSsoLinkRequest` requires the same code, a NOC `username` of at most 254 characters, and a `password` of at most 1,024 characters. ASP.NET request validation rejects missing or out-of-range values before the controller calls the application service.

The username and password confirm an existing local NOC account. Email claims do not select or create accounts. See [Microsoft Entra sign-in](../../../reference/API.md#microsoft-entra-sign-in).
