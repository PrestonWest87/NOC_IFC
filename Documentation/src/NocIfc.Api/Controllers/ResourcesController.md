# `NocIfc.Api/Controllers/ResourcesController.cs`

**Source:** [`src/NocIfc.Api/Controllers/ResourcesController.cs`](../../../../src/NocIfc.Api/Controllers/ResourcesController.cs)

## Routes

`/api/v1/resources`, with `RequirePage("Resource Allocation")` on the class:

- `GET /equipment`, `GET /personnel`, `GET /home-base`, and `GET /sites` need only the page grant. `GET /sites` returns the fiber sites the user may see with their single Resource Allocation status (`ResourceSiteResponse`); equipment changes can recompute it, with no AIOps dependency.
- `POST /equipment`, `PUT /equipment/{id}`, `DELETE /equipment/{id}`, and the same three under `/personnel` need `Action: Manage Resources`. Creates return 201.
- `POST /equipment/import` and `POST /personnel/import` need `Action: Manage Resources`; they take `ResourceCsvImportRequest` and return `ResourceImportResponse`.
- `PUT /equipment/{id}/assignment` and `PUT /personnel/{id}/assignment` need `Action: Allocate Resources` or `Action: Manage Resources`.
- `PUT /sites/{id}/status` needs `Action: Allocate Resources` or `Action: Manage Resources`; it takes `ResourceSiteStatusRequest`.
- `GET /equipment-categories` needs only the page grant; `POST /equipment-categories`, `PUT /equipment-categories/{key}`, and `DELETE /equipment-categories/{key}` need `RequireAdministrator` and take `EquipmentCategoryRequest`.
- `GET /readiness-brief` and `GET /readiness-brief/status` need only the page grant; `POST /readiness-brief/generate` needs `Action: Allocate Resources` or `Action: Manage Resources`. Generation runs on the shared `DashboardBriefGenerationState` (process-local progress, restore-aware) with [`ReadinessBriefCommands`](../../NocIfc.Application/Features/Resources/ReadinessBriefCommands.md).
- `PUT /home-base` needs `RequireAdministrator`.

Every response is built with the current home base. Writes resolve the acting user from the session (401 if absent) and map errors: `KeyNotFoundException` → 404, `ArgumentException` → 422 (invalid input or an unknown site/tech). Deleting a tech returns their equipment to the home base. Business rules live in [`ResourceCommands`](../../NocIfc.Application/Features/Resources/ResourceCommands.md); response shapes are in [`ResourceContracts`](../Contracts/ResourceContracts.md). See the [Resource Allocation API](../../../API.md).

Tests: `ResourcesControllerTests` (authorization through the real attributes; status mapping, assignments, and home-base labels against a migrated database; the fiber-site filter, equipment-derived status, manual override, and recomputation after equipment changes).
