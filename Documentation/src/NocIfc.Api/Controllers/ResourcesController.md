# `NocIfc.Api/Controllers/ResourcesController.cs`

**Source:** [`src/NocIfc.Api/Controllers/ResourcesController.cs`](../../../../src/NocIfc.Api/Controllers/ResourcesController.cs)

## Routes

`/api/v1/resources`, with `RequirePage("Resource Management")` on the class:

- `GET /equipment`, `GET /personnel`, and `GET /home-base` need only the page grant.
- `POST /equipment`, `PUT /equipment/{id}`, `DELETE /equipment/{id}`, the same three under `/personnel`, and `PUT /home-base` also need `RequireAdministrator`. Creates return 201.

Every response is built with the current home base. Writes resolve the acting user from the session (401 if absent) and map errors: `KeyNotFoundException` → 404, `ArgumentException` → 422 (invalid input or an unknown site/tech). Deleting a tech returns their equipment to the home base. Business rules live in [`ResourceCommands`](../../NocIfc.Application/Features/Resources/ResourceCommands.md); response shapes are in [`ResourceContracts`](../Contracts/ResourceContracts.md). See the [Resource Management API](../../../API.md).

Tests: `ResourcesControllerTests` (authorization through the real attributes, plus status mapping and home-base labels against a migrated database).
