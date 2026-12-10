# `NocIfc.Api/Controllers/ResourcesController.cs`

**Source:** [`src/NocIfc.Api/Controllers/ResourcesController.cs`](../../../../src/NocIfc.Api/Controllers/ResourcesController.cs)

## Routes

`/api/v1/resources`, with permissions on each route (no class-level page check, so the Administration section can read without the page):

- `GET /equipment`, `GET /personnel`, and `GET /sites` need `page.resources` with `tab.resources.board`, `tab.resources.equipment`, or `tab.resources.personnel` (the board and both record tabs share these records), or `resources.settings.manage` alone. `GET /sites` returns the fiber sites the user may see with their single Resource Allocation status (`ResourceSiteResponse`); equipment changes can recompute it, with no AIOps dependency.
- `GET /home-base` opens with the page and any Resource Allocation tab, or `resources.settings.manage`.
- `POST /equipment`, `PUT /equipment/{id}`, `DELETE /equipment/{id}`, and the same three under `/personnel` need `page.resources` and `resources.manage`. Creates return 201.
- `POST /equipment/import` and `POST /personnel/import` need `page.resources` and `resources.manage`; they take `ResourceCsvImportRequest` and return `ResourceImportResponse`.
- `PUT /equipment/{id}/assignment` and `PUT /personnel/{id}/assignment` need `page.resources` and `resources.allocate` or `resources.manage`.
- `PUT /sites/{id}/status` needs `page.resources` and `resources.allocate` or `resources.manage`; it takes `ResourceSiteStatusRequest`.
- `GET /equipment-categories` needs the page with the board or equipment tab, or `resources.settings.manage`; `POST /equipment-categories`, `PUT /equipment-categories/{key}`, and `DELETE /equipment-categories/{key}` need `resources.settings.manage` and take `EquipmentCategoryRequest`.
- `GET /readiness-brief` and `GET /readiness-brief/status` need `page.resources` and `tab.resources.brief`; `POST /readiness-brief/generate` also needs `reports.generate`. Generation runs on the shared `DashboardBriefGenerationState` (process-local progress, restore-aware) with [`ReadinessBriefCommands`](../../NocIfc.Application/Features/Resources/ReadinessBriefCommands.md).
- `PUT /home-base` needs `resources.settings.manage`.

Every response is built with the current home base. Writes resolve the acting user from the session (401 if absent) and map errors: `KeyNotFoundException` → 404, `ArgumentException` → 422 (invalid input or an unknown site/tech). Deleting a tech returns their equipment to the home base. Business rules live in [`ResourceCommands`](../../NocIfc.Application/Features/Resources/ResourceCommands.md); response shapes are in [`ResourceContracts`](../Contracts/ResourceContracts.md). See the [Resource Allocation API](../../../API.md).

Tests: `ResourcesControllerTests` (authorization through the real attributes; status mapping, assignments, and home-base labels against a migrated database; the fiber-site filter, equipment-derived status, manual override, and recomputation after equipment changes).
