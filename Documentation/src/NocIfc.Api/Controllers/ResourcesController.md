# `NocIfc.Api/Controllers/ResourcesController.cs`

**Source:** [`src/NocIfc.Api/Controllers/ResourcesController.cs`](../../../../src/NocIfc.Api/Controllers/ResourcesController.cs)

## Routes

`/api/v1/resources`, with `RequirePage("Resource Management")` on the class:

- `GET /equipment` and `GET /personnel` need only the page grant.
- `POST /equipment`, `PUT /equipment/{id}`, `DELETE /equipment/{id}`, and the same three under `/personnel` also need `RequireAdministrator`. Creates return 201.

Writes resolve the acting user from the session (401 if absent) and map errors: `KeyNotFoundException` → 404, `InvalidOperationException` → 409 (a delete blocked by references), `ArgumentException` → 422 (invalid input or an unknown site/tech). Business rules live in [`ResourceCommands`](../../NocIfc.Application/Features/Resources/ResourceCommands.md); response shapes are in [`ResourceContracts`](../Contracts/ResourceContracts.md). See the [Resource Management API](../../../API.md).

Tests: `ResourcesControllerTests` (authorization through the real attributes, plus status mapping against a migrated database).
