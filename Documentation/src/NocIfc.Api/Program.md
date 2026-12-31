# `NocIfc.Api/Program.cs`

**Source:** [`src/NocIfc.Api/Program.cs`](../../../src/NocIfc.Api/Program.cs)

## Runtime role

This is the ASP.NET Core API composition root. It registers MVC controllers (with the global [`LastAdministratorExceptionFilter`](Authorization/LastAdministratorExceptionFilter.md) mapping the last-administrator rule to 409), OpenAPI, CORS, the full application/infrastructure graph, singleton WebSocket/restore coordinators, HTTP clients, and SQLite. `DATABASE_URL` is mandatory. The API does not run schema migrations; readiness requires the latest EF migration, applied beforehand by [`NocIfc.Migrator`](../NocIfc.Migrator/Program.md).

## HTTP pipeline

Controller model-validation failures are mapped through [`FastApiValidationResponseFactory`](Validation/FastApiValidationResponseFactory.md) to a compatibility-shaped 422. CORS origins come from `CORS_ORIGINS` or default to localhost production/dev UI origins; credentials, methods, and headers are allowed for those explicit origins. Pipeline order is forwarded headers, WebSockets, routing, rate limiter, CORS, [`SessionAuthenticationMiddleware`](Middleware/SessionAuthenticationMiddleware.md), ASP.NET authentication protocol handlers, controllers, `/ws`, and `/openapi/v1.json`. The custom session gate runs first so the Microsoft OIDC callback remains inside restore-maintenance gating and API-request tracking.

`UseForwardedHeaders` applies `X-Forwarded-For` only from `172.16.0.0/12` (nginx reaches the API through the Docker bridge gateway) and loopback, so `RemoteIpAddress` is the real client for failed-login evidence, reset rate limiting, and the login limiter. `X-Forwarded-Proto` is left unprocessed because `BackupRestoreController` reads it directly. The `login` rate-limit policy is a fixed window of 10 requests per minute per client IP; rejections return `429` with `{detail:{code:"rate_limited",message}}`.

Optional Microsoft Entra settings are loaded once at startup: an administrator-managed row in `microsoft_sso_settings` overrides the environment fallbacks. The settings must identify one tenant, one client application, a client secret, and the exact callback URI when enabled. Changes in Settings > Administration > Auth require an API restart. The OIDC authorization-code handler uses PKCE, pins both authorization and token-redemption requests to the public callback (the API does not trust forwarded protocol), validates the configured tenant plus the `oid` subject claim, and never saves provider tokens. The callback creates a five-minute, hash-only handoff bound to a per-code, host-only HttpOnly cookie; the SPA exchanges both for a normal NOC session or confirms an existing local account.

## Service registration

The audit feature registers `AuditLogCommands` and `AuditLogQueries` with `IAuditLogStore` backed by `SqliteAuditLogStore`; page/tab access records and the existing feature-change events share `account_audit_events`.

The host registers feature commands/queries as scoped services with their SQLite port implementations, including `IThreatSourceSyncStore`, `IApplicationBrandingStore`/`BrandingSettingsCommands`, typed external clients with explicit timeouts, shared `SqliteConnectionFactory`, backup encryption settings/manager, and singleton restore control/coordinator. Fiber Incident Console registers its transactional SQLite store, board/response/communication/closure commands, database settings store, SQL Server read-only metadata client, and KMZ writer. `IFiberNetworkProvider`, `ISqlServerReadOnlyMetadataClient`, and `ISqlServerFiberTopologyDiagnosticClient` are all bound to `FiberGatewayClient`, which forwards to the separate fiber gateway (`FIBER_GATEWAY_URL`, `FIBER_GATEWAY_TOKEN`, 90 s timeout, 64 MiB responses); the API process never connects to the fiber SQL Server. `OperationalEmailIncidentSender` adapts the existing Operational Email send/history command for incident-scoped grouped sends. `SqliteEmailSender` is exposed through both normal and Operational Email sender interfaces. `ProviderAwareLlmClient` is the underlying chat/connection-test implementation; `CachedLlmChatCompletionClient` decorates chat completions with `SqliteLlmCompletionCache` while model-limit discovery and connection tests continue through the provider client. `ArkansasFireCoverage` is loaded from its required embedded resource during startup; missing geometry prevents API startup.

[`DashboardBriefGenerationState`](Services/DashboardBriefGenerationState.md) and `CustomReportGenerationState` hold asynchronous progress in process memory. The state holder also implements [`IFiberIncidentBriefGenerationTrigger`](Services/IFiberIncidentBriefGenerationTrigger.md), which the incident controller invokes after a successful close. `AiopsWebSocketHub` is a hosted background service that sends dashboard snapshots and revalidates connected sessions. `RestoreCoordinator` resumes an active marker after API restart and gates API/background writers before restore.

## Environment parsing and configuration boundary

Notification destinations, crime alert contacts, and the SAP status feed are captured as environment fallbacks and resolved dynamically against database overrides. `ALLOW_PRIVATE_LLM_ENDPOINTS` is a startup-snapshotted boolean and defaults false. OpenAPI is available at `/openapi/v1.json` for route-contract checks.

## Adding a route or service

Keep controller actions thin: bind/validate HTTP inputs, apply page/action/admin attributes, call one application use case, and map a DTO result. New persistence or provider behavior belongs in a port plus infrastructure adapter; add the DI registration here and update the matching API/page reference. [API inventory](../../reference/API.md), [permissions](../../administration/PERMISSIONS.md), and [architecture](../../architecture/ARCHITECTURE.md) are the cross-feature references.
