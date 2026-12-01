# `NocIfc.Api/Program.cs`

**Source:** [`src/NocIfc.Api/Program.cs`](../../../src/NocIfc.Api/Program.cs)

## Runtime role

This is the ASP.NET Core API composition root. It registers MVC controllers, OpenAPI, CORS, the full application/infrastructure graph, singleton WebSocket/restore coordinators, HTTP clients, and SQLite. `DATABASE_URL` is mandatory. The API does not run schema migrations; readiness requires the latest EF migration, applied beforehand by [`NocIfc.Migrator`](../NocIfc.Migrator/Program.md).

## HTTP pipeline

Controller model-validation failures are mapped through [`FastApiValidationResponseFactory`](Validation/FastApiValidationResponseFactory.md) to a compatibility-shaped 422. CORS origins come from `CORS_ORIGINS` or default to localhost production/dev UI origins; credentials, methods, and headers are allowed for those explicit origins. Pipeline order is WebSockets, routing, CORS, [`SessionAuthenticationMiddleware`](Middleware/SessionAuthenticationMiddleware.md), controllers, `/ws`, and `/openapi/v1.json`.

## Service registration

The host registers feature commands/queries as scoped services with their SQLite port implementations, typed external clients with explicit timeouts, shared `SqliteConnectionFactory`, backup encryption settings/manager, and singleton restore control/coordinator. `SqliteEmailSender` is exposed through both normal and Operational Email sender interfaces. `ProviderAwareLlmClient` backs both LLM chat and connection-test ports. `ArkansasFireCoverage` is loaded from its required embedded resource during startup; missing geometry prevents API startup.

`DashboardBriefGenerationState` and `CustomReportGenerationState` hold asynchronous progress in process memory. `AiopsWebSocketHub` is a hosted background service that sends dashboard snapshots and revalidates connected sessions. `RestoreCoordinator` resumes an active marker after API restart and gates API/background writers before restore.

## Environment parsing and configuration boundary

Integration destinations and Elastic options are captured as environment fallbacks and then resolved dynamically against database overrides. `ALLOW_PRIVATE_LLM_ENDPOINTS` is a startup-snapshotted boolean and defaults false. Elastic request timeout must be finite `(0,120]`; max results must be 1–5,000; malformed values fail startup. OpenAPI is available at `/openapi/v1.json` for route-contract checks.

## Adding a route or service

Keep controller actions thin: bind/validate HTTP inputs, apply page/action/admin attributes, call one application use case, and map a DTO result. New persistence or provider behavior belongs in a port plus infrastructure adapter; add the DI registration here and update the matching API/page reference. [API inventory](../../API.md), [permissions](../../PERMISSIONS.md), and [architecture](../../ARCHITECTURE.md) are the cross-feature references.
