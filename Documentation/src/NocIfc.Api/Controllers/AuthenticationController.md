# `NocIfc.Api/Controllers/AuthenticationController.cs`

**Source:** [`src/NocIfc.Api/Controllers/AuthenticationController.cs`](../../../../src/NocIfc.Api/Controllers/AuthenticationController.cs)

## Route base and public operations

`[ApiController]` controller at `/api/v1/auth`. Public actions are registration validation/completion, login, password-reset request/completion; the middleware's fixed public-route set must stay aligned with these actions.

| Route | Behavior |
|---|---|
| `GET register/validate` | Resolves the invite token; returns a sanitized invite or 400 for invalid/expired/used. |
| `POST register` | Maps `RegistrationRequest` to the application command; returns user/token or 400 on `RegistrationException`. |
| `POST login` | Rate-limited by the `login` policy (10 per minute per client IP, `429` when exceeded). Allows an empty body to preserve FastAPI-style per-field 422 errors, authenticates, returns a sanitized profile/token, or generic 401. Failed credentials are recorded for optional threshold alerting. |
| `POST request-password-reset` | Submits identifier plus remote IP; always returns generic accepted text and asynchronously notifies eligible reviewers after the response. |
| `POST reset-password` | Completes a capability reset; returns 200 or safe invalid-token/validation response. |

## Authenticated actions

`GET me` re-reads the current user profile/grants. `POST logout` uses the request-scoped user and exact token from [`AuthenticatedUserContext`](../Authentication/AuthenticatedUserContext.md) and revokes that session. `POST update-profile` delegates profile/password validation and returns Bad Request for application argument errors. `POST update-theme` validates supported themes in the application layer. `POST update-clock-format` saves the boolean `clock_24h` preference. `POST update-favorites` replaces the user's starred views; the application layer validates count, duplicates, and in-app route links.

The middleware authenticates these actions before controller execution; the controller still checks context defensively and emits structured 401 if absent. Page/action authorization for these self-service routes is not required beyond a valid session.

## Notifications and error behavior

Failed-login evidence errors are logged without changing the generic login response. If the threshold store returns a claim, [`DeferredEmail`](../Services/DeferredEmail.md) sends a plain-text alert through the SMTP relay after the response; send failure is logged and does not change the already returned login response. Reset-review email uses the same post-response pattern and generic public response, preserving anti-enumeration.

See [authentication API contract](../../../reference/API.md), [`AuthenticationService`](../../NocIfc.Application/Features/Identity/AuthenticationService.md), and [`SessionAuthenticationMiddleware`](../Middleware/SessionAuthenticationMiddleware.md).
