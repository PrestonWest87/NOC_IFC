# `NocIfc.Api/Controllers/BrandingController.cs`

**Source:** [`src/NocIfc.Api/Controllers/BrandingController.cs`](../../../../src/NocIfc.Api/Controllers/BrandingController.cs)

## Route and access

Base route `/api/v1/system/branding`.

| Route | Access | Behavior |
|---|---|---|
| `GET /` | Public, no secrets | Returns configured branding or defaults for sign-in and application-shell rendering. |
| `PUT /` | `page.admin`, `tab.admin.application`, `settings.application.manage` | Validates and saves the complete branding request; records the authenticated username. |

The public GET is method-specific in [`SessionAuthenticationMiddleware`](../Middleware/SessionAuthenticationMiddleware.md); PUT still resolves a bearer session. Invalid/null request bodies and branding validation errors return HTTP 422. See [API branding contract](../../../reference/API.md).
