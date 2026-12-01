# `NocIfc.Api/Authentication/AuthenticatedUserContext.cs`

**Source:** [`src/NocIfc.Api/Authentication/AuthenticatedUserContext.cs`](../../../../src/NocIfc.Api/Authentication/AuthenticatedUserContext.cs)

## Request-scoped context

Static helper stores the resolved `AuthenticatedUser` and raw session token under private object keys in `HttpContext.Items`. `GetUser`/`GetToken` return typed values or `null`; only middleware can call the internal `Set` method. The context lasts for one HTTP request and is not shared across requests or sockets.

`SessionAuthenticationMiddleware` is the writer. Permission filters and controller helpers read this context instead of reparsing headers or querying identity independently. Long-lived WebSocket requests do not rely on this `HttpContext` after upgrade; `AiopsWebSocketHub` keeps and periodically re-resolves its own token/user pair.
