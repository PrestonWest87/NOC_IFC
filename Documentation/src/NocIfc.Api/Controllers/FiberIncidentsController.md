# `FiberIncidentsController.cs`

**Source:** [`src/NocIfc.Api/Controllers/FiberIncidentsController.cs`](../../../../src/NocIfc.Api/Controllers/FiberIncidentsController.cs)

This controller exposes the Fiber Incident Console REST API. It handles the active board, company/type configuration, crew groups and milestones, network layers and reference data, route preview, incident create/detail/history, AI briefs, circuit and route changes, restoration, timeline, company-group email, closure, and KMZ artifacts.

Circuit additions use row IDs from the reference directory and return a refreshed incident snapshot. After `CloseAsync` commits, the controller starts the AI brief through `IFiberIncidentBriefGenerationTrigger` and returns its generation ID. This background work is covered by the close grant and does not delay closure.

Every route requires `page.fiber-incidents`. Mutations also require `fiber.incidents.create`, `fiber.incidents.manage`, `fiber.incidents.communications.send`, or `fiber.incidents.close`.

The controller maps invalid input to 422, lifecycle/configuration/released-group conflicts to 409, missing records to 404, and unavailable source data to 503. It does not expose source response bodies.
