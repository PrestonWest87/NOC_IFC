# `FiberIncidentsController.cs`

**Source:** [`src/NocIfc.Api/Controllers/FiberIncidentsController.cs`](../../../../src/NocIfc.Api/Controllers/FiberIncidentsController.cs)

Feature REST adapter for active-board, network-layer/reference reads, create/detail/history, crew/route/restoration/timeline mutations, company-group email, close, KMZ download, and retry. The class requires `page.fiber-incidents`; mutations add `fiber.incidents.create`, `fiber.incidents.manage`, `fiber.incidents.communications.send`, or `fiber.incidents.close`. It maps invalid input to 422, lifecycle conflicts to 409, missing records to 404, and unavailable GIS to 503 without leaking source response bodies.
