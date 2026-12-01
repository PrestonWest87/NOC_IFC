# `NocIfc.Api/Validation/FastApiValidationResponseFactory.cs`

**Source:** [`src/NocIfc.Api/Validation/FastApiValidationResponseFactory.cs`](../../../../src/NocIfc.Api/Validation/FastApiValidationResponseFactory.cs)

## Model-binding compatibility

`FastApiValidationResponseFactory.Create(ActionContext)` replaces ASP.NET Core `[ApiController]`'s default invalid-model response with HTTP 422 and a FastAPI-like `{detail:[...]}` body. For each model-state error it identifies the owning controller parameter and maps binding source to `query`, `path`, `header`, or `body`. Nested fields are converted to snake_case and represented as a `loc` array.

JSON decoder exceptions emit `type=json_invalid` and `msg="JSON decode error"`; other validation errors use `type=value_error` and the binder's message (or `Input should be a valid value`). `input` is the attempted model-state value. This factory only maps framework binding errors; explicit application exceptions/authorization use their own structured response contracts.

The API host installs this factory in `ApiBehaviorOptions`. Changes to the response shape require OpenAPI/contract checks and updates to [`API.md`](../../../API.md).
