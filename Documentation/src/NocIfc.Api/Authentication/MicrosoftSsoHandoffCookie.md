# `MicrosoftSsoHandoffCookie`

**Source:** [`src/NocIfc.Api/Authentication/MicrosoftSsoHandoffCookie.cs`](../../../../src/NocIfc.Api/Authentication/MicrosoftSsoHandoffCookie.cs)

Builds and validates the cookie name for one Microsoft-to-SPA sign-in handoff. A valid code is exactly 43 URL-safe characters. The cookie name uses the `__Host-noc-microsoft-handoff-` prefix and the first 16 code characters; invalid codes do not produce a cookie name.

The cookie stores the browser-binding proof, not the handoff code. It is host-only, uses path `/`, and is `HttpOnly`, `Secure`, essential, and `SameSite=Strict`. Its maximum age is the five-minute flow lifetime in [`MicrosoftSsoService`](../../NocIfc.Application/Features/Identity/MicrosoftSsoService.md). The deletion options use the same path and security attributes so the browser removes the matching cookie after a successful exchange or link.

The code and cookie proof are both required by the [Microsoft Entra exchange and link routes](../../../reference/API.md#microsoft-entra-sign-in).
