# `NocIfc.Api/Validation/FastApiValidationResponseFactory.cs`

**Source:** [`src/NocIfc.Api/Validation/FastApiValidationResponseFactory.cs`](../../../../src/NocIfc.Api/Validation/FastApiValidationResponseFactory.cs)

## Model-binding compatibility

`FastApiValidationResponseFactory.Create(ActionContext)` replaces ASP.NET Core `[ApiController]`'s default invalid-model response with HTTP 422 and a FastAPI-like `{detail:[...]}` body. For each model-state error it identifies the owning controller parameter and maps binding source to `query`, `path`, `header`, or `body`. Nested fields are converted to snake_case and represented as a `loc` array.

JSON decoder exceptions emit `type=json_invalid` and `msg="JSON decode error"`. Other validation errors use `type=value_error` and the binder's message, or `Input should be a valid value`. `input` contains the attempted model-state value.

For `BackupRestore.StageBackup`, a binding failure is also logged as a warning. The warning includes:

- the client's `X-Backup-Upload-Id`, if it contains at most 64 letters, digits, `-`, or `_`;
- the HTTP trace ID;
- request `Content-Length` and `Content-Type`;
- each field's error messages and exception type.

These details let operators diagnose a rejected multi-gigabyte upload from the `api` logs. File contents are never logged. This factory maps framework binding errors only; application exceptions and authorization failures use separate structured response contracts.

The API host installs this factory in `ApiBehaviorOptions`. Changes to the response shape require OpenAPI/contract checks and updates to [`API.md`](../../../reference/API.md).
