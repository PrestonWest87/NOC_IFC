# `FiberIncidentsController.cs`

**Source:** [`src/NocIfc.Api/Controllers/FiberIncidentsController.cs`](../../../../src/NocIfc.Api/Controllers/FiberIncidentsController.cs)

Feature REST adapter for active-board, company/type configuration, counted crew groups and milestones, network-layer/reference reads, the write-free `route-preview` trace, create/detail/history, per-incident AI brief read/generate/status (generate also needs `reports.generate`), route/restoration/timeline mutations, company-group email, close, KMZ download, and retry. The class requires `page.fiber-incidents`; mutations add `fiber.incidents.create`, `fiber.incidents.manage`, `fiber.incidents.communications.send`, or `fiber.incidents.close`. It maps invalid input to 422, lifecycle/configuration/released-group conflicts to 409, missing records to 404, and unavailable source data to 503 without leaking source response bodies.
