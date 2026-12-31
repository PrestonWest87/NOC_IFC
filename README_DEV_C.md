# NOC IFC C# Conversion Record

> **Current status — 2026-12-31**
>
> - The active `dev` stack uses the C# API, Worker, SolarWinds Webhook, Fiber Gateway, and one-shot Migrator with the existing React frontend. The user-directed `feature/ef-core-persistence` merge promoted the runtime to `dev`.
> - `dev` uses project `noc-ifc-dev`, storage `./data-dev`, and ports 8102/8099/8503/5174.
> - Conversion work happened on the now-retired `dev-c` branch. References to `dev-c` below describe that historical work.
> - EF Core migrations own the SQLite schema. The repository contains no Python. The one-shot `migrate` service adopts existing Alembic `20261125_0025` databases in place. See [EF Core schema ownership](#ef-core-schema-ownership-2026-12-01).
> - The optional C++ benchmark gate remains open. No C++ project is present.
> - For current endpoint, schema, permission, scheduling, and per-file behavior, start with [`Documentation/README.md`](Documentation/README.md) and [`Documentation/src/README.md`](Documentation/src/README.md).
>
> This file preserves the conversion's dated design and progress record. Current source and the Documentation guides take precedence over earlier plans and checkpoint notes.

## Conversion purpose and decisions (historical)

The conversion replaced the Python backend with C# while retaining the React frontend and its HTTP and WebSocket contracts. C++ remained optional and would be considered only if profiling justified native code.

Decisions recorded during the conversion:

- C# owns the running API, worker, webhook, persistence, integrations, and application workflows.
- C++ is an optional native compute library for measured CPU bottlenecks, not a second general-purpose backend.
- No Python runtime or Python package set is shipped in an active application container.
- ~~Python may remain isolated in host-side/offline tools such as historical database migration and data-seeding utilities.~~ Superseded 2026-12-01: EF Core migrations and `NocIfc.Migrator` replaced the remaining Python tooling.
- Retire the local scikit-learn article classifier and Keep/Dismiss feedback feature.
- Preserve the external LLM provider integrations; they are configured remote services, not bundled model weights.
- Keep the existing frontend architecture and public API behavior. Removing the classifier and feedback controls is a focused feature removal, not a frontend rewrite.
- The conversion work began from `dev` and was developed on the isolated `dev-c` branch. The completed C# runtime was merged into `dev` at the user's request on 2026-12-01; future `dev-c`-specific changes still require a separate request before synchronization. Documentation checkpoint commits and pushes to `dev-c` were authorized during conversion.

The conversion used GitHub issue [#1 — Re-architect and rebuild the back end in a C lang. C++ and C#](https://github.com/PrestonWest87/NOC_IFC/issues/1) as its checklist and status log.

## Conversion baseline and compatibility constraints (historical)

The conversion started from a Python 3.11 FastAPI API, scheduler worker, and SolarWinds webhook that shared SQLite. An intermediate conversion checkpoint had replaced the runtime with C# but retained Python tools for host-side database migration/bootstrap, encrypted-backup maintenance, and route-contract comparison. The 2026-12-01 EF Core work removed those tools; the current repository contains no Python.

The original Python source and checked-in documentation established these compatibility requirements. The conversion used them as migration references; the Python runtime source is no longer present in the repository:

- 18 API routers and a documented inventory of 203 paths / 219 HTTP operations.
- 45 SQLAlchemy models and SQLite migration head `20261123_0023`.
- 23 scheduler-managed jobs, including Central-time/DST schedules, dynamic reload, non-overlap, and jobs that cannot be disabled.
- REST authorization, structured 401/403 behavior, user sessions, site scoping, WebSocket authorization/revalidation, and WebSocket message shapes.
- `POST /regional/compile-map` returns a six-position response consumed positionally by the frontend.
- SolarWinds webhook signing, validation, payload normalization, and accepted-response behavior.
- Operational Email snapshots, scheduling, attachments, recipient routing, and backup/restore behavior.

The table records the Python-to-C# source mapping used during conversion. It is not a current file inventory:

| Original Python source | Responsibility | C# target / retained tool |
|---|---|---|
| `src/api/main.py`, `src/api/routes/` | REST, WebSocket, middleware, endpoint binding | Feature-scoped controllers and WebSocket handlers in `src/NocIfc.Api/` |
| `src/services.py` | Cross-cutting domain behavior and data access | Feature use cases in `NocIfc.Application`; query adapters in `NocIfc.Infrastructure` |
| `src/models/schema.py`, `src/core/db.py` | SQLite schema and connection behavior | `NocIfc.Infrastructure/Persistence/Sqlite/` |
| `src/scheduler.py`, `src/workers/` | Job schedule and provider jobs | `src/NocIfc.Worker/Jobs/` |
| `src/webhook_listener.py` | SolarWinds ingestion host | `src/NocIfc.Webhook/` |
| `src/core/`, `src/utils/` | Configuration, permissions, email, LLM, backup, validation | Split by domain/application/infrastructure responsibility |
| `migrations/` | Alembic history and SQLite upgrades (retained host-side) | `migrations/` plus `tools/offline-python/` |
| `scripts/` | Legacy runtime seed/restore launchers | Offline database/backup tools under `tools/offline-python/` |
| `web/` | React, Vite, Nginx, frontend assets | Retained unchanged |
| Root Python `Dockerfile`, `docker-compose.yml`, and `requirements*.txt` | Retired Python runtime image/configuration | Removed from `dev-c`; C# uses `deploy/Dockerfile.backend` and `compose.yaml` |

The conversion replaced `src/services.py`, `src/scheduler.py`, and their compatibility shims with feature-scoped C# application use cases. An intermediate checkpoint retained Python under `src/core/` and `src/models/` for host-side database and backup tools. The 2026-12-01 EF Core work removed those tools.

## Model and feedback retirement (historical)

There is no neural-network implementation in the repository. The local model is a scikit-learn TF-IDF plus logistic-regression article classifier. Its artifact was absent from the inspected mounted data directories, but the code supports inference when an artifact exists and includes scheduled/manual training, Settings UI, permissions, and backup integration. The separately configured OpenAI-compatible, Ollama, and vLLM integrations are used for briefs and reports and remain in scope for the C# port.

The conversion retired the local classifier and feedback feature:

- Removed model inference and the `joblib` artifact path from article scoring.
- Removed `src/train_model.py`, weekly retraining, manual retraining/count endpoints, and the ML Settings tab/actions.
- Removed classifier-specific permissions, `scikit-learn`/`joblib` runtime dependencies, tests, and documentation.
- Removed Keep/Dismiss controls, request paths, feedback-label behavior, and feedback-driven keyword-weight changes.
- Retained deterministic keyword scoring and explicit administrator/operator keyword-weight editing.
- Preserved existing keyword weights. Feedback-derived and manually edited weights could not be distinguished reliably, so they were not reset without a separate approved data correction.
- Kept historical feedback columns and rows inert during the initial behavior removal. Any later cleanup requires an additive migration with backup and rollback coverage.
- Kept old backup packages readable and integrity-checked. Restore does not reinstate a retired classifier artifact from a legacy package.

## Target architecture (conversion design)

The initial design was a modular monolith with three separately deployable C# process hosts. Those three shared application and infrastructure libraries and did not call one another over the network. Later work added the Fiber Gateway and Migrator hosts. See the current architecture documentation for the active host boundaries. The design kept SQLite and its shared volume. Splitting the database or creating per-feature microservices would add distributed transaction, migration, backup, and restore work before removing the existing code duplication.

Dependency direction:

1. `NocIfc.Domain` contains domain types and rules and has no web, database, or integration dependency.
2. `NocIfc.Application` contains feature use cases and narrow ports needed by those use cases.
3. `NocIfc.Infrastructure` implements persistence and external-system ports.
4. `NocIfc.Api`, `NocIfc.Worker`, and `NocIfc.Webhook` are composition roots and transport/host adapters. They call shared application use cases; they do not contain duplicate business rules.

Add abstractions at real boundaries: SQLite access, email delivery, external feeds, LLM providers, system time, and optional native compute. Avoid an interface or generic repository for every class/table. Use feature-specific queries and keep SQL behavior explicit where that best preserves the legacy schema.

### HTTP API style

- Use ASP.NET Core MVC controllers as the default for REST operations. Organize controllers by feature/resource rather than putting all operations into one controller or one large `Program.cs` route map.
- Keep controllers as thin HTTP adapters: bind and validate requests, apply authorization policies, call an application use case, and return a response DTO. Do not put business logic or SQLite queries in controllers.
- Preserve existing `/api/v1` paths, methods, status codes, JSON shapes, and permission behavior. Centralize exception and validation response mapping and verify it with contract tests.
- ASP.NET Core's `[ApiController]` validation defaults differ from FastAPI's validation response (including status code and body shape). Configure a compatibility response rather than allowing framework defaults to change the frontend contract.
- Keep health/readiness in a small diagnostics controller. WebSockets use a dedicated connection handler, not an MVC action. The separate SolarWinds webhook host can use a focused controller.
- Avoid a generic `BaseController` unless a concrete repeated HTTP concern requires it; use shared middleware, filters, authorization policies, and application services for cross-cutting behavior.

## Initial planned file structure (historical)

The tree below records the proposed layout at conversion kickoff; it is not a literal current inventory. The active source paths are under `src/NocIfc.*`, the active deployment files are `compose.yaml`, `compose.dev-c.yaml`, and `deploy/`, and the current source/documentation mirror is indexed from [`Documentation/src/README.md`](Documentation/src/README.md).

```text
NOC_IFC/
├── README.md                         # Existing project overview
├── README_DEV_C.md                   # This migration plan
├── NocIfc.sln
├── global.json                       # Pinned .NET SDK
├── Directory.Build.props             # Shared compiler/analyzer settings
├── Directory.Packages.props          # Central package versions
├── .editorconfig
├── compose.yaml                      # Canonical tracked Compose topology
├── compose.dev-c.yaml                # dev-c project name, ports, and data-dev-c
├── contracts/
│   └── permission_catalog.json       # Shared Python/C# permission contract
│
├── src/
│   ├── NocIfc.Domain/
│   │   ├── Identity/
│   │   │   ├── AuthenticatedUser.cs
│   │   │   ├── FailedLoginAlert.cs
│   │   │   ├── LoginCredential.cs
│   │   │   ├── LoginUser.cs
│   │   │   ├── PendingRegistrationInvite.cs
│   │   │   ├── PasswordResetRequestInfo.cs
│   │   │   ├── RecoveryEmailRequestInfo.cs
│   │   │   ├── RegistrationInviteInfo.cs
│   │   │   ├── RoleDefinition.cs
│   │   │   ├── UserAdminTarget.cs
│   │   │   └── UserDirectoryEntry.cs
│   │   ├── Threat/
│   │   │   ├── CisaKevEntry.cs
│   │   │   ├── KeywordWeight.cs
│   │   │   ├── ThreatArticle.cs
│   │   │   ├── RssCatalog.cs
│   │   │   ├── ThreatStatus.cs
│   │   │   └── ThreatHuntingData.cs
│   │   ├── Dashboard/
│   │   │   ├── ExecutiveIntel.cs
│   │   │   ├── InternalRiskData.cs
│   │   │   └── OperationalDashboard.cs
│   │   ├── AIOps/
│   │   │   └── AiopsDashboard.cs
│   │   ├── Logbook/
│   │   │   └── ShiftLogEntry.cs
│   │   ├── Regional/
│   │   │   └── GeoJsonFeedStatus.cs
│   │   ├── Reporting/
│   │   ├── Settings/
│   │   │   ├── RiskScoringSettings.cs
│   │   │   ├── MonitoredLocationEntry.cs
│   │   │   └── SettingsReferenceDirectoryEntry.cs
│   │   └── OperationalEmail/
│   │
│   ├── NocIfc.Application/
│   │   ├── Abstractions/
│   │   │   ├── Identity/
│   │   │   │   ├── IUserSessionResolver.cs
│   │   │   │   ├── IAuthenticationStore.cs
│   │   │   │   ├── IAccountRecoveryStore.cs
│   │   │   │   ├── IFailedLoginAlertStore.cs
│   │   │   │   ├── IRecoveryEmailStore.cs
│   │   │   │   ├── IRoleDirectory.cs
│   │   │   │   ├── IRoleWriter.cs
│   │   │   │   ├── IPasswordVerifier.cs
│   │   │   │   ├── IPasswordHasher.cs
│   │   │   │   ├── ISiteTypeDirectory.cs
│   │   │   │   ├── IUserDirectory.cs
│   │   │   │   └── IUserAdminStore.cs
│   │   │   ├── Clock/
│   │   │   ├── Persistence/
│   │   │   ├── Settings/
│   │   │   │   ├── IApplicationSettingsStore.cs
│   │   │   │   ├── IAiSmtpSettingsStore.cs
│   │   │   │   ├── IAssetInventoryStore.cs
│   │   │   │   ├── IFacilityDirectoryStore.cs
│   │   │   │   ├── IOperationalIntegrationSettingsStore.cs
│   │   │   │   ├── IRiskScoringSettingsStore.cs
│   │   │   │   ├── ISchedulerSettingsStore.cs
│   │   │   │   └── ISettingsReferenceDirectoryStore.cs
│   │   │   ├── Threat/
│   │   │   │   ├── ICisaKevStore.cs
│   │   │   │   ├── IRssSettingsStore.cs
│   │   │   │   ├── IThreatArticleStore.cs
│   │   │   │   ├── IThreatStatusStore.cs
│   │   │   │   └── IThreatHuntingStore.cs
│   │   │   ├── Dashboard/
│   │   │   │   ├── IExecutiveIntelStore.cs
│   │   │   │   ├── IInternalRiskStore.cs
│   │   │   │   └── IOperationalDashboardStore.cs
│   │   │   ├── AIOps/
│   │   │   │   └── IAiopsDashboardStore.cs
│   │   │   ├── Email/
│   │   │   │   └── IEmailSender.cs
│   │   │   ├── Logbook/
│   │   │   │   └── IShiftLogbookStore.cs
│   │   │   ├── Regional/
│   │   │   │   ├── IRegionalPreferenceStore.cs
│   │   │   │   ├── IRegionalDataStore.cs
│   │   │   │   ├── INwsForecastProvider.cs
│   │   │   │   ├── IRegionalCountyGeometryProvider.cs
│   │   │   │   ├── IRegionalHazardSyncProvider.cs
│   │   │   │   └── IRegionalWildfireProvider.cs
│   │   │   ├── Elastic/
│   │   │   │   └── IElasticEventSource.cs
│   │   │   ├── Feeds/
│   │   │   ├── Llm/
│   │   │   │   ├── ILlmConnectionTester.cs
│   │   │   │   └── ILlmChatCompletionClient.cs
│   │   │   └── NativeCompute/
│   │   └── Features/
│   │       ├── Identity/
│   │       │   ├── AccountRecoveryCommands.cs
│   │       │   ├── AuthenticationService.cs
│   │       │   ├── CapabilityTokenHash.cs
│   │       │   ├── EmailAddressRules.cs
│   │       │   ├── PermissionCatalog.cs
│   │       │   ├── RoleAccessPolicy.cs
│   │       │   ├── RoleCommands.cs
│   │       │   ├── RoleQueries.cs
│   │       │   ├── RecoveryEmailCommands.cs
│   │       │   ├── RecoveryReviewerQueries.cs
│   │       │   ├── SiteTypeQueries.cs
│   │       │   ├── UserAdminCommands.cs
│   │       │   └── UserDirectoryQueries.cs
│   │       ├── Regional/
│   │       │   ├── RegionalWeatherPreferenceCommands.cs
│   │       │   ├── RegionalForecastQueries.cs
│   │       │   ├── RegionalMapQueries.cs
│   │       │   ├── RegionalHazardSyncCommands.cs
│   │       │   ├── RegionalWildfireQueries.cs
│   │       │   ├── RegionalDataQueries.cs
│   │       │   └── RegionalGeoJsonViewportFilter.cs
│   │       ├── AIOps/
│   │       │   ├── AiopsDashboardQueries.cs
│   │       │   └── AiopsInvestigationState.cs
│   │       ├── Logbook/
│   │       │   └── ShiftLogbookCommands.cs
│   │       ├── Threat/
│   │       │   ├── CisaKevQueries.cs
│   │       │   ├── KeywordScorer.cs
│   │       │   ├── RssSettingsCommands.cs
│   │       │   ├── ThreatArticleQueries.cs
│   │       │   ├── ThreatStatusQueries.cs
│   │       │   ├── ThreatHuntingQueries.cs
│   │       │   └── ThreatHuntingCommands.cs
│   │       ├── Dashboard/
│   │       │   ├── DashboardQueries.cs
│   │       │   ├── ExecutiveIntelQueries.cs
│   │       │   └── InternalRiskQueries.cs
│   │       ├── AIOps/
│   │       ├── Regional/
│   │       ├── Reporting/
│   │       ├── Settings/
│   │       │   ├── ApplicationSettingsCommands.cs
│   │       │   ├── AiSmtpSettingsCommands.cs
│   │       │   ├── AssetInventoryCommands.cs
│   │       │   ├── CsvRecordParser.cs
│   │       │   ├── FacilityDirectoryCommands.cs
│   │       │   ├── LlmConnectionTestCommands.cs
│   │       │   ├── OperationalIntegrationSettingsCommands.cs
│   │       │   ├── RiskScoringCommands.cs
│   │       │   ├── SchedulerSettingsCommands.cs
│   │       │   ├── SiteContactRules.cs
│   │       │   └── SettingsReferenceDirectoryCommands.cs
│   │       ├── OperationalEmail/
│   │       └── BackupRestore/
│   │
│   ├── NocIfc.Infrastructure/
│   │   ├── Persistence/
│   │   │   ├── Sqlite/
│   │   │   │   ├── SqliteConnectionFactory.cs
│   │   │   │   ├── SqliteReadinessProbe.cs
│   │   │   │   ├── SqliteCisaKevStore.cs
│   │   │   │   ├── SqliteRssSettingsStore.cs
│   │   │   │   ├── SqliteInternalRiskStore.cs
│   │   │   │   ├── SqliteExecutiveIntelStore.cs
│   │   │   │   ├── SqliteThreatArticleStore.cs
│   │   │   │   ├── SqliteThreatStatusStore.cs
│   │   │   │   ├── SqliteThreatHuntingStore.cs
│   │   │   │   ├── SqliteRegionalPreferenceStore.cs
│   │   │   │   ├── SqliteRegionalDataStore.cs
│   │   │   │   ├── SqliteRegionalHazardSyncStore.cs
│   │   │   │   ├── SqliteShiftLogbookStore.cs
│   │   │   │   ├── SqliteOperationalDashboardStore.cs
│   │   │   │   ├── SqliteAiopsDashboardStore.cs
│   │   │   │   ├── SqliteAuthenticationStore.cs
│   │   │   │   ├── SqliteAccountRecoveryStore.cs
│   │   │   │   ├── SqliteFailedLoginAlertStore.cs
│   │   │   │   ├── SqliteRecoveryEmailStore.cs
│   │   │   │   ├── SqliteUserSessionResolver.cs
│   │   │   │   ├── SqliteRoleDirectory.cs
│   │   │   │   ├── SqliteSiteTypeDirectory.cs
│   │   │   │   ├── SqliteUserDirectory.cs
│   │   │   │   ├── SqliteUserAdminStore.cs
│   │   │   │   ├── SqliteJson.cs
│   │   │   │   ├── SqliteApplicationSettingsStore.cs
│   │   │   │   ├── SqliteAiSmtpSettingsStore.cs
│   │   │   │   ├── SqliteAssetInventoryStore.cs
│   │   │   │   ├── SqliteFacilityDirectoryStore.cs
│   │   │   │   ├── SqliteSettingsReferenceDirectoryStore.cs
│   │   │   │   ├── SqliteOperationalIntegrationSettingsStore.cs
│   │   │   │   ├── SqliteRiskScoringSettingsStore.cs
│   │   │   │   └── SqliteSchedulerSettingsStore.cs
│   │   │   └── Queries/
│   │   ├── Email/
│   │   │   └── SqliteEmailSender.cs
│   │   ├── Security/
│   │   │   └── BCryptPasswordVerifier.cs
│   │   ├── Integrations/
│   │   │   ├── Feeds/
│   │   │   ├── Weather/
│   │   │   │   ├── NwsForecastClient.cs
│   │   │   │   ├── ArkansasFireCoverage.cs
│   │   │   │   ├── RegionalHazardSyncClient.cs
│   │   │   │   └── WfcaWildfireClient.cs
│   │   │   ├── Elastic/
│   │   │   │   └── ElasticSearchClient.cs
│   │   │   ├── Llm/
│   │   │   │   └── ProviderAwareLlmClient.cs
│   │   │   └── Email/
│   │   ├── BackupRestore/
│   │   └── NativeCompute/            # Only if the C++ gate passes
│   │
│   ├── NocIfc.Api/
│   │   ├── Controllers/
│   │   │   ├── AuthenticationController.cs
│   │   │   ├── AccountRecoveryController.cs
│   │   │   ├── ApplicationSettingsController.cs
│   │   │   ├── AiSmtpSettingsController.cs
│   │   │   ├── AssetInventoryController.cs
│   │   │   ├── DiagnosticsController.cs
│   │   │   ├── DashboardController.cs
│   │   │   ├── FacilitiesController.cs
│   │   │   ├── LlmController.cs
│   │   │   ├── PermissionsController.cs
│   │   │   ├── SettingsReferenceDirectoriesController.cs
│   │   │   ├── ThreatController.cs
│   │   │   ├── ThreatHuntingController.cs
│   │   │   ├── UserAdminController.cs
│   │   │   ├── UserInvitationsController.cs
│   │   │   ├── RecoveryEmailController.cs
│   │   │   ├── RecoveryEmailAdminController.cs
│   │   │   ├── AIOps/AiopsRcaReadController.cs
│   │   │   ├── Regional/RegionalController.cs
│   │   │   ├── Identity/
│   │   │   ├── Threat/
│   │   │   ├── AIOps/
│   │   │   ├── Regional/
│   │   │   ├── Settings/
│   │   │   ├── Logbook/ShiftLogbookController.cs
│   │   │   └── OperationalEmail/
│   │   ├── Authentication/AuthenticatedUserContext.cs
│   │   ├── Authorization/PermissionFilters.cs
│   │   ├── Contracts/RoleDefinitionRequest.cs
│   │   ├── Contracts/RoleResponse.cs
│   │   ├── Contracts/LoginRequest.cs
│   │   ├── Contracts/LoginResponse.cs
│   │   ├── Contracts/InvitationResponses.cs
│   │   ├── Contracts/RegistrationRequest.cs
│   │   ├── Contracts/PasswordResetRequestResponse.cs
│   │   ├── Contracts/ApplicationSettingsContracts.cs
│   │   ├── Contracts/AiSmtpSettingsContracts.cs
│   │   ├── Contracts/AssetInventoryContracts.cs
│   │   ├── Contracts/DashboardContracts.cs
│   │   ├── Contracts/ExecutiveIntelResponse.cs
│   │   ├── Contracts/CisaKevResponse.cs
│   │   ├── Contracts/FacilityDirectoryContracts.cs
│   │   ├── Contracts/RssSettingsContracts.cs
│   │   ├── Contracts/ThreatArticleContracts.cs
│   │   ├── Contracts/ThreatStatusContracts.cs
│   │   ├── Contracts/ThreatHuntingContracts.cs
│   │   ├── Contracts/IntegrationSettingsContracts.cs
│   │   ├── Contracts/SchedulerSettingsContracts.cs
│   │   ├── Contracts/ShiftLogbookContracts.cs
│   │   ├── Contracts/SettingsReferenceDirectoryContracts.cs
│   │   ├── Contracts/RecoveryEmailRequestResponse.cs
│   │   ├── Contracts/UserAdminRequests.cs
│   │   ├── Contracts/UserDirectoryResponse.cs
│   │   ├── Contracts/AiopsDashboardContracts.cs
│   │   ├── Middleware/SessionAuthenticationMiddleware.cs
│   │   ├── WebSockets/
│   │   └── Program.cs
│   ├── NocIfc.Worker/
│   │   ├── Jobs/
│   │   ├── Scheduling/
│   │   └── Program.cs
│   └── NocIfc.Webhook/
│       ├── Controllers/SolarWindsController.cs
│       └── Program.cs
│
├── native/                           # Not created until profiling justifies it
│   └── NocIfc.Compute/
│       ├── CMakeLists.txt
│       ├── include/nocifc_compute.h   # Stable, versioned C ABI
│       └── src/
│
├── web/                              # Existing React/Vite/Nginx application
├── assets/
│   └── regional/                     # Canonical map inputs/generated artifacts
│
├── qa/                               # Tracked .NET/contract test projects
│   ├── NocIfc.Application.Tests/
│   │   ├── SqliteRegionalPreferenceStoreTests.cs
│   │   ├── RegionalForecastQueriesTests.cs
│   │   ├── RegionalHazardSyncCommandsTests.cs
│   │   ├── RegionalHazardSyncClientTests.cs
│   │   ├── NwsForecastClientTests.cs
│   │   ├── RegionalMapQueriesTests.cs
│   │   ├── ArkansasFireCoverageTests.cs
│   │   ├── WfcaWildfireClientTests.cs
│   │   ├── RegionalWildfireQueriesTests.cs
│   │   ├── RegionalDataQueriesTests.cs
│   │   ├── SqliteRegionalDataStoreTests.cs
│   │   ├── SqliteRegionalHazardSyncStoreTests.cs
│   │   ├── ShiftLogbookCommandsTests.cs
│   │   ├── SqliteShiftLogbookStoreTests.cs
│   │   ├── AiopsDashboardQueriesTests.cs
│   │   ├── SqliteAiopsDashboardStoreTests.cs
│   │   ├── ThreatHuntingQueriesTests.cs
│   │   ├── ThreatHuntingCommandsTests.cs
│   │   ├── ElasticSearchClientTests.cs
│   │   └── SqliteThreatHuntingStoreTests.cs
│   ├── NocIfc.Api.Tests/
│   ├── NocIfc.IntegrationChecks/
│   ├── NocIfc.ContractChecks/
│   └── Fixtures/
│       ├── Api/
│       └── Sqlite/
│
├── tools/
│   ├── offline-python/
│   │   ├── pyproject.toml
│   │   ├── requirements.lock
│   │   ├── migrations/               # Historical Alembic revisions, host-side
│   │   └── seed/
│   └── assets/
│       └── build-basemap.mjs          # One canonical basemap generator
│
├── deploy/
│   ├── Dockerfile.backend             # Shared stages; separate runtime targets
│   └── compose.production.yaml
├── Documentation/
│   ├── architecture/
│   ├── contracts/
│   ├── data/
│   └── operations/
└── .github/
    └── workflows/
        └── build-and-verify.yml
```

The `native/` project and `NocIfc.Infrastructure/NativeCompute/` adapter remain absent until a C++ use case passes the benchmark gate. Keep the existing `web/` application structure; this is not a frontend rewrite. The only planned frontend feature deletions are the classifier and Keep/Dismiss UI.

## Build and deployment decisions (historical plan)

- Pin the .NET SDK and centralize package versions and compiler/analyzer settings at the solution root.
- Build API, worker, and webhook from a shared multi-stage backend Dockerfile, publishing separate minimal runtime images. Reuse build layers without copying tests, docs, offline Python tools, or frontend source into runtime images.
- Keep the frontend in its existing independent Node/Vite-to-Nginx image. Preserve `/api/`, `/ws`, REST paths, payloads, session behavior, and error responses so the frontend does not need an API rewrite.
- Keep tracked `compose.yaml` as the only application Compose entrypoint; it includes `compose.dev-c.yaml`. The retired Python root Dockerfile, Compose file, and runtime requirements are deleted from this branch. The C# project uses main-compatible host ports and isolated `./data-dev-c`; do not mount `data/` or `data-dev/`.
- Run the existing Alembic migration tool from a pinned host-side Python environment as an explicit pre-start deployment step. It remains the single schema-migration authority and is excluded from all application images. C# services verify that the database is at the expected revision and fail readiness rather than attempting startup migrations in three processes.
- Port operational backup/restore into shared C# infrastructure so the API and any offline C# command-line utility reuse one implementation. Keep legacy encrypted package compatibility, including retired model payloads.
- Generate the regional basemap once in the build and share the resulting artifact with the backend and web build. The current backend consumes geometry built from frontend assets, and the generator currently runs in more than one build path.
- Use `qa/` for tracked tests. The existing `tests/` directory is intentionally local-only/ignored; do not stage or re-add it.
- CI should build/test .NET, run contract and persistence checks, build the unchanged frontend, exercise offline migration compatibility on disposable SQLite databases, build Compose targets, and inspect backend images for Python executables/packages.
- If C++ is introduced, build it with CMake and run native tests as a separate optional CI stage. Only backend images that call the native library should include it.

### Isolated `dev-c` Compose setup (historical)

`compose.yaml` is the only application stack and includes `compose.dev-c.yaml`. The C# project uses Docker's built-in `bridge` network and matches main's host ports: API 8101, webhook 8100, production UI 8501, and optional Vite HMR 5173 are published on host interfaces. Nginx reaches the API through the Docker host-gateway alias. Backend containers run as the host UID/GID so their shared `./data-dev-c` bind mount remains writable by the host migration tool. Set `DEV_C_UID`/`DEV_C_GID` if the host account is not 1000:1000.

Before starting C# writers, prepare the separate dev-c database with the pinned Python 3.11 tool environment in `tools/offline-python/`. Its lockfile contains only offline migration/bootstrap and encrypted-backup conversion dependencies; `.venv` is ignored and the tooling directory is excluded from application images. The fresh-database command refuses to overwrite an existing database, requires `DEFAULT_ADMIN_PASSWORD`, runs the existing migration/bootstrap, and verifies head `20261125_0025` plus the admin account. C# UI restore requires current-head backups; use `upgrade_backup.py` on the host to migrate/repackage an older encrypted backup without touching the active database.

```bash
uv sync --project tools/offline-python --locked --python 3.11
uv run --project tools/offline-python --locked python tools/offline-python/prepare_dev_c_database.py
DEV_C_UID="$(id -u)" DEV_C_GID="$(id -g)" docker compose up --build -d
```

To migrate an older encrypted backup before uploading it to Settings > Backup & Restore:

```bash
uv run --project tools/offline-python --locked python tools/offline-python/upgrade_backup.py \
  /path/to/older-backup.nocbackup /path/to/current-head-backup.nocbackup
```

On `dev-c`, use only isolated `./data-dev-c` storage. Never point this Compose project at `./data` or `./data-dev`; use a separate backup/restore validation workflow before any active database switch.

## Original implementation phases and acceptance gates

These phase descriptions are retained as project history. The checked boxes and the current-status section below supersede the proposed sequencing and any earlier incomplete-state statements.

### 1. Baseline and branch isolation

- [x] Confirmed conversion work began from `dev` and remained isolated from `main` and `original-main`.
- [x] Kept `dev-c` in its own worktree/Compose project/data directory and preserved unrelated worktree content.
- [x] Regenerated API/OpenAPI and permission inventories and compared representative REST/WebSocket/frontend contracts.
- [x] Recorded SQLite schema head, scheduler jobs/settings, and backup format. Representative performance baselines remain an open issue #1 follow-up.

**Gate:** the parity inventory and isolated dev-c deployment are reproducible before porting begins.

### 2. Retire scikit-learn and Keep/Dismiss

- Remove the classifier, artifact loading, training script/job/routes, Settings UI/actions, permissions, backup model handling, `scikit-learn`/`joblib`, and associated docs/tests.
- Remove Keep/Dismiss actions, endpoints, stored-feedback behavior, and feedback-driven keyword-weight updates.
- Retain keyword scoring and explicit keyword-weight settings. Preserve current keyword weights; do not infer or reset which changes came from feedback.
- Keep historical feedback storage inert initially. Drop old columns/data only in a separately tested migration after backup compatibility is established.
- Keep old encrypted backups verifiable and restorable without reinstating a retired model artifact.

**Gate:** no model/feedback code path or UI remains; keyword scoring and unaffected article workflows pass regression checks.

### 3. Create the C# solution and container build

- Add the solution projects and dependency rules from the target tree.
- Implement configuration, logging, health/readiness, structured errors, and a backend image with no Python runtime.
- Keep API, worker, and webhook as separate process images sharing the same application/infrastructure libraries.

**Gate:** all C# images build; their startup and health checks work in isolated dev-c Compose; the existing frontend reaches the API through the same proxy paths.

### 4. Establish persistence and migration behavior

- Port the SQLite connection and query layer against the existing schema without changing schema semantics as a side effect of ORM setup.
- Keep Alembic as a single host-side migration command; run it once before C# services start, not from API/worker/webhook startup.
- Add schema-version readiness checks and tests for fresh, current-head, legacy, and partial databases.

**Gate:** row preservation, indexes/constraints, backup/restore, and concurrent-start behavior pass on disposable database copies.

### 5. Port API features by vertical slice

For each feature, port controller action, application use case, persistence query, permission check, and parity test together. Organize controllers by feature/resource; do not create one controller per operation or move business logic into controllers. Suggested order:

1. Authentication, sessions, authorization catalog, user administration, recovery.
2. Settings, reference directories, and read-only dashboard/threat data.
3. Regional data, map compilation, AIOps/RCA, and shift logbook.
4. Reporting, LLM integrations, and Operational Email.
5. Backup, restore, and other administrative operations.

Preserve API and WebSocket contracts, the six-position regional map response, exact permission strings, site scoping, and structured 401/403 semantics.

**Gate per slice:** contract, authorization, persistence, and unchanged-frontend workflow checks pass before the slice is considered ported.

### 6. Port worker jobs and webhook

- Port SolarWinds webhook validation/normalization as its own C# host.
- Port scheduler jobs incrementally, calling shared application use cases rather than duplicating route logic.
- Preserve Central-time/DST schedules, startup policy, bounds, dynamic reload, non-overlap, last-good-data handling, and delivery deduplication.
- Use fake external transports while validating email, paging, and other side effects.

**Gate:** one active scheduler and webhook writer only; no duplicate alerts/emails; job recovery and reload checks pass.

### 7. Add C++ only after measuring C#

- Profile representative workloads after the C# implementation is functional.
- Port only a proven CPU bottleneck; likely candidates to measure include scoring, AIOps clustering, IOC extraction, and geometry calculations.
- Expose a narrow versioned C ABI and call it through one C# P/Invoke adapter. Do not use C++/CLI in Linux containers or let native types leak into application/domain code.
- Require reproducible benchmark improvement and matching correctness tests before keeping a native component.

**Gate:** C++ is omitted if it does not deliver a meaningful measured improvement without correctness or operational regressions.

### 8. Cut over and retire Python runtime

- [x] Validate against isolated dev-c storage, stop Python writers, and switch the tracked default Compose stack to C#.
- [x] Prepare/migrate the host database, verify backup/restore, and validate C# API/Worker/Webhook plus the unchanged frontend and route contracts.
- [x] Keep host-side migration/bootstrap, encrypted-backup maintenance, and route-contract comparison under `tools/offline-python` and minimal `src/core`/`src/models` support; exclude these tools from application images.
- [x] Remove the Python API, scheduler, webhook, service modules, root Python image/Compose/dependency manifests, and obsolete AIOps seeder from `dev-c`.

**Runtime-removal gate:** API/Worker/Webhook images contain no Python executable or package set. Manual frontend/workflow review and broader production cutover remain separate release gates.

## Issue #1 progress log

Issue #1 was used as the master checklist. The latest status is recorded on GitHub; the bullets below preserve the conversion acceptance checklist:

- [x] Lock target architecture, route/permission/schema compatibility inventory, and isolated dev-c project.
- [ ] Record representative C# performance baselines and profile CPU candidates before deciding whether C++ is justified.
- [x] Remove local classifier and Keep/Dismiss feature.
- [x] Add C# solution, layered modules, feature-scoped MVC controllers, isolated dev-c Compose, health checks, and backend images.
- [x] Port SQLite access and schema readiness; validate host-side migrations and fresh-database preparation.
- [x] Port identity/permissions and REST/WebSocket feature groups; compare against the historical route inventory.
- [x] Port worker jobs and SolarWinds webhook.
- [x] Port LLM, email, backup, and restore workflows.
- [ ] Evaluate C++ candidate(s) and record a benchmark decision. No native project is added without a measured bottleneck.
- [x] Verify React/Vite/Nginx contract compatibility, rollback-capable restore, and Python-free runtime images.
- [x] Update current architecture, API, schema, deployment, and operations references; label retained Python material as historical or host-only.

## Conversion checkpoint before EF Core persistence (2026-11-30)

At this checkpoint, the C# runtime conversion was implemented on `dev-c`; optional C++ profiling remained pending. The issue #1 progress checklist was refreshed on 2026-11-30. The entries below record the state at that time, not the current runtime.

- Removed the local scikit-learn classifier, training routes/job/permission, Keep/Dismiss actions, and related UI controls. Keyword weights and scoring remain; historical `human_feedback` column values remain inert and are no longer exposed by the service serializer.
- New backups omit the retired classifier. Legacy encrypted packages remain verifiable, but restore ignores model payloads and does not overwrite an existing stale artifact.
- Added the .NET 10 solution, shared SQLite connection factory, schema-version readiness probe, MVC diagnostics and global application-settings controllers, and separate C# API Docker image. `/health` and `/ready` retain their paths and basic response shapes; readiness requires Alembic head `20261125_0025`, while migration execution remains host-side Python.
- Added C# session validation against existing `user_sessions` and legacy `users.session_token` rows, plus MVC permissions-catalog, authentication, user-admin, and application-settings controllers. Login verifies existing Python bcrypt hashes, creates compatible session tokens, and returns the same sanitized profile/grants. Hashed invitation validation, single-use registration, and user-admin invitation list/create/resend/revoke are ported, along with `/auth/me`, logout, theme updates, profile/password updates, account-type changes, and assisted resets. Password-reset requests are rate-limited and anti-enumerating; review, one-time reset tokens, session revocation, and audit events are ported. Recovery-email request/review, mailbox verification, resend cooldown, and reviewer notifications are also ported. Global application defaults preserve recipient secrecy and validate the selected SMTP/Gmail profile before enabling failed-login alerts. Role choices/definitions, site types, the sanitized user directory, custom-role create/update, display-account creation, user role/status changes, and session revocation preserve permission boundaries. The canonical permission data now lives in `contracts/permission_catalog.json`, consumed by both Python and C#.
- Ported keyword scoring into `NocIfc.Domain`/`NocIfc.Application` with a unit test for matching and score capping; it is not yet used by the Python ingestion worker.
- Ported notification/Elastic integration settings with environment fallback, explicit reset-to-environment behavior, validation, secret-safe reads, and changed-field-only audit; ported registry-backed scheduler settings reads/writes with revision increments, Central-time validation, job bounds, non-disableable safety jobs, and transactional audit.
- Ported Fiber/ONPAGE and network-order/circuit reference directories with scoped reads, administrator-only ordered replacement, CSV merge/replace, reciprocal links, and row-count-only audits. Added permissioned read-only CISA KEV listing with date lookback and result bounds.
- Ported all read-only Threat Telemetry GETs: paginated RSS triage/detail, CISA KEV, cloud outages, Microsoft 365 feed freshness/service mapping, and perimeter-crime incidents, with tab permissions and response-shape compatibility.
- Ported RSS Settings catalog reads and admin keyword/feed bulk-add, weight-update, and delete operations; the existing Settings RSS UI now has matching C# routes. Added operational dashboard metrics, pinned/live articles, current hazards, threat trends, tab-filtered saved briefs, and authorized article pin/score actions.
- Added permissioned Internal Risk snapshot/history reads with legacy JSON payloads and failure-notice-safe saved briefs.
- Ported the Settings AI/SMTP tab read/write path with write-only secret handling, provider-change key clearing, test email through the saved active profile, and provider-aware LLM connection testing with private-endpoint policy.
- Ported Facilities site-type-scoped reads, admin location edit/import, site-contact validation/replace, and contact preservation for same-name sites on replace imports. Added administrator-only software and hardware asset CSV replacement endpoints for the existing Internal Assets tab.
- Ported Global Risk executive intelligence using persisted OSINT, CISA, crime, hazard, history, and scoring settings, including CIS thresholds, manual/hybrid overrides, output annotations, and daily score persistence.
- Ported Regional Grid site-scoped location reads, the site-type catalog, per-user weather preferences, cached GeoJSON layer selection/summary, current-alert filtering, WGS84 viewport filtering, feed freshness and active-event metadata, weather-alert logs, and cached NWS forecasts.
  - Six-position map compilation added NWS overlays, county-code fallback, site/hazard intersections, viewport filtering, analytics, and a 120-second versioned result cache. It rebuilds submitted rows from the caller's authorized database locations.
  - Permissioned manual hazard sync combines NWS alerts, SPC outlooks, and filtered USGS feeds. It uses a shared 60-second NWS lease, conditional requests, CAP lifecycle reconciliation, last-good cache retention, and the active sender for earthquake/wildfire proximity email.
  - NWS alert geometry is intersected with the projected Arkansas county boundary and its 50-mile buffer. Missing or invalid geometry retains county/state fallback precision.
  - WFCA support covers wildfire incidents, perimeters, and FIRMS footprints within 50 miles of Arkansas. It includes small-fire site proximity, viewport filtering, five-minute caching, and last-good fallback. WFCA perimeter shards are grouped as MultiPolygon, not topologically dissolved.
- Ported permissioned, site-scoped AIOps board/site reads, process-local investigation state, and `/api/v1/rca/analyze`. Analysis uses patient-zero/domain clustering, fleet-provider detection, cloud/BGP/weather correlations, and chronic insights restricted to users with all site-type grants.
  - `/api/v1/rca/acknowledge` and `/api/v1/rca/dispatch` validate complete alert sets before atomically recording workflow and site-modification metadata.
  - `/api/v1/rca/needs-dispatch` updates only active, uncorrelated site alerts and enforces the active-alert precondition.
  - `/api/v1/rca/site-maintenance` validates ETR dates, tracks operator metadata, and clears stale maintenance values when maintenance is cleared.
  - `/api/v1/rca/resolve-site` and `/api/v1/rca/resolve-alert` resolve alerts transactionally and append site-scoped timeline events.
  - `/api/v1/rca/generate-ticket` retains the Central-time, plain-text ticket format. `/api/v1/rca/send-ticket` sends through the active email sender and marks alerts dispatched only after successful delivery.
  - `/api/v1/rca/sitrep` returns a deterministic global correlation report and can prepend the configured LLM executive summary for users with access to all sites. Its POST actions preserve their individual grants and all-site checks for rolling-summary refresh, scoring rationale, and KEV security audit.
- Ported Shift Logbook role/date-scoped reads, role catalog, authenticated-author entry creation, ownership/manager-checked soft delete and restore, plus handoff-summary generation with bounded map/reduce, source-fidelity prompts, a 30-second timeout, deterministic fallback, and optional auto-append.
- Ported Threat Hunting IOC listing and repeated-CVE grouping, validated OSINT pivots, bounded quoted-term article search, paginated Elastic-cache reads, manual Elastic sync, and bounded SIEM triage across both `/api/v1/hunting` and the legacy `/api/v1/threat` aliases. Manual sync and triage retain their page/tab/action authorization and compatible skip/error/payload-size responses.
- The no-cache C# Docker build passed all 163 tests (139 application, 24 API). Isolated HTTP smoke checks covered:
  - Authentication and settings, plus read-only Threat Telemetry GETs.
  - Regional Grid locations, site types, weather preferences, GeoJSON layer/viewport/lifecycle filtering, weather-alert logs, six-position map compilation and its site-scope/permission checks, wildfire bounds/permissions, and manual hazard-sync action authorization.
  - Shift Logbook reads, creation, soft delete, restore, summaries, and ownership checks.
  - AIOps board/site reads, investigation and analysis scope, RCA-analysis denial, and admin/full-site chronic insights.
  - Acknowledgement/dispatch permission, site-scope, and atomic-update checks; needs-dispatch validation/scope/preconditions; and maintenance permission/scope/date/clear behavior.
  - Site/alert resolution permission/scope/idempotence, ticket render/send authorization/scope, and disabled-SMTP failure checks.
  - SITREP authorization/actions, full-site denial, and deterministic output.
  - RSS management; Facilities edits/import/site contacts; Internal Assets imports; operational dashboard reads and article actions; Internal Risk history; Global Risk scoring; Threat Hunting and both sync/triage route prefixes; payload bounds; and page/tab/action permissions.

  NWS, SPC, USGS, WFCA, LLM, and SMTP integrations used test doubles or disabled settings. No live provider credentials were used, and no SMTP delivery was attempted.

  At this checkpoint, the C# API was not yet wired into Compose. The Python API/Worker/Webhook still served scheduled operations. Remaining work included other backend slices; Backup & Restore and Danger Zone settings; dashboard/internal risk and brief generation; other manual syncs; full LLM/email/Operational Email workflows; WebSockets; scheduled C# Worker jobs; the webhook; and Compose cutover.

- Added the POST `/api/v1/rca/sitrep` action dispatcher. `refresh_briefing`, `scoring_rationale`, and `security_audit` each enforce their own action grant; scoring rationale and security audit also require access to every site type. Rolling summaries are persisted only after successful LLM output, and the KEV audit uses configured tech-stack context.
- Latest no-cache C# Docker build passes all 164 tests (140 application, 24 API). Isolated smoke checks cover the three POST SITREP actions, including full-site denial and deterministic disabled-AI results; no live LLM or SMTP credentials were used.
- Ported Reporting Shared Library list/save/delete with the existing payload bounds, display ordering, and Report Builder/Shared Library permissions.
- Latest no-cache C# Docker build passes all 166 tests (142 application, 24 API). Isolated smoke checks cover Shared Library empty/read/save/delete workflows and denial of report saves without the dispatch grant.
- Ported the Daily Fusion archive read with newest-report-date-first ordering and its dedicated tab grant.
- Latest no-cache C# Docker build passes all 167 tests (143 application, 24 API). HTTP smoke checks confirm the Daily Fusion tab grant and archive ordering.
- Ported Reporting Builder article search through the shared bounded quoted-term parser, preserving the compact article result shape.
- Latest C# tests remain 167 (143 application, 24 API); HTTP smoke checks cover quoted-term OR search, results, malformed phrase responses, and lookback bounds.
- Ported Daily Fusion generation for the prior Chicago calendar day, including bounded cyber/KEV/weather/cloud inputs, provider-aware summarization, deterministic fallback, and report-date upsert persistence.
- Latest no-cache C# Docker build passes all 171 tests (147 application, 24 API). HTTP smoke checks verify Daily Fusion action permissions and the disabled-AI response without modifying the archive.
- Ported Daily Fusion broadcast with recipient bounds/validation, escaped Markdown-to-HTML content, and the active configured sender.
- Latest no-cache C# Docker build passes all 173 tests (149 application, 24 API). HTTP smoke checks cover dispatch permission, missing/invalid recipients, and SMTP-disabled delivery without network activity.
- Ported Custom Report broadcast with its title/time email layout, safe HTML conversion, recipient validation, and active-sender delivery.
- Latest no-cache C# Docker build passes all 174 tests (150 application, 24 API). Isolated checks cover custom title/content formatting and rejection of missing or invalid recipients without SMTP calls.
- Ported Custom Report Builder's asynchronous generation/status flow with selected-article or bounded search inputs, provider-aware source-grounded map/reduce, Central-time metadata, process-local progress/results, and separate Report Builder/Generate Reports grants.
- Latest no-cache C# Docker build passes all 177 tests (153 application, 24 API). Isolated checks cover map/reduce generation, selected-article loading, search fallback, disabled-AI/map-failure handling, and HTTP input bounds, permission denial, background status/result polling and result consumption; no live LLM or SMTP requests were made.
- Ported `GET /reporting/executive-intel` as the Daily Fusion compatibility alias, reusing CIS scoring with the source route's zero-weather/no-crime inputs and Daily Fusion tab permission.
- Latest no-cache C# Docker build passes all 178 tests (154 application, 24 API). Smoke checks cover the Reporting alias's Daily Fusion grant and zero-weather/no-crime response; no live provider calls were made.
- Ported `POST /email/send` used by Regional Grid HTML situation reports, with the active sender, bounded base64 attachments, basename handling, and `Action: Send Email` authorization.
- Latest no-cache C# Docker build passes all 180 tests (156 application, 24 API). Isolated HTTP checks cover permission denial, attachment decoding/rejection, bounds, and disabled-SMTP behavior without network delivery.
- Ported saved Unified, Global, and Internal brief broadcast routes using persisted briefs, current risk badges, safe Markdown rendering, either-page access, and Dispatch Exec Report authorization; internal failure notices are not sent.
- Latest no-cache C# Docker build passes all 184 tests (159 application, 25 API). HTTP smoke checks cover broadcast permissions, missing recipients, and disabled-SMTP delivery without network activity.
- Ported `POST /llm/executive-weather-brief` for Regional Grid using the selected LLM provider and bounded site-risk analytics, with the existing page/tab/action grants.
- Latest no-cache C# Docker build passes all 186 tests (161 application, 25 API). HTTP smoke checks cover page/tab/action authorization and the disabled-AI response; no live LLM or SMTP call was made.
- Ported Dashboard article BLUF generation with the source-length bounds, provider-aware LLM calls, persistent `ai_bluf` updates, and Operational-tab/AI-function grants; failed LLM output is not saved as a successful BLUF.
- Latest no-cache C# Docker build passes all 188 tests (163 application, 25 API). HTTP smoke checks cover trigger-action denial, missing articles, and disabled-AI behavior; no live LLM or SMTP call was made.
- Ported `POST /dashboard/generate-rolling-summary` through the shared SITREP rolling-summary use case, preserving saved-summary behavior and Operational-tab/Generate Reports grants.
- Ported `POST /dashboard/generate-scoring-rationale` through the shared typed SITREP rationale use case with Global Risk/Trigger AI permissions.
- Latest no-cache C# Docker build passes all 188 tests (163 application, 25 API). HTTP smoke checks cover both Dashboard generation grants and their disabled-AI responses.
- Ported asynchronous `POST /dashboard/generate-unified-brief` and progress polling with provider-aware cyber/physical map-reduce, source-grounded synthesis, failure-safe persistence, and the Unified Brief tab/action grants.
- Latest no-cache C# Docker build passes all 190 tests (165 application, 25 API). HTTP smoke checks cover generate/status permissions, unknown IDs, and the disabled-AI completion path; no live LLM or SMTP calls were made.
- Ported asynchronous Global Threat Brief generation/status with US/CI and actor filtering, structured map outputs, programmatic sector/CVE assembly, Arkansas hazard context, and persisted results.
- Latest no-cache C# Docker build passes all 192 tests (167 application, 25 API). HTTP smoke checks cover Global Risk/Generate Reports permissions and the disabled-AI progress result; no live LLM or SMTP calls were made.
- Ported asynchronous Internal Asset Risk Brief generation/status from the latest persisted internal-risk snapshot and recent CISA KEVs, with provider-aware context-bounded map/reduce, failure-safe persistence, and Internal Risk/Generate Reports grants.
- Latest no-cache C# Docker build passes all 194 tests (169 application, 25 API). HTTP smoke checks cover allowed/denied generation, unknown generation IDs, and asynchronous missing-snapshot errors; no live LLM or SMTP calls were made.
- Ported synchronous `POST /dashboard/generate-internal-risk` with inventory deduplication, exact-version OSINT/CISA KEV correlations, source CIS scoring modes/overrides, atomic snapshot persistence, and the `last_internal_risk` mirror.
- Latest no-cache C# Docker build passes all 196 tests (171 application, 25 API). HTTP smoke checks cover the Generate Risk Snapshot grant, calculated response/applied overrides, snapshot persistence, and risk mirror; no live provider calls were made.
- Ported `POST /threat/sync-cisa-kev` with a bounded CISA catalog client, existing-ID deduplication, transactional inserts, and the CISA KEV/Manually Sync Data grants.
- Latest no-cache C# Docker build passes all 199 tests (174 application, 25 API). HTTP smoke checks cover CISA manual-sync denial; provider parsing, command flow, and SQLite deduplication are tested without live CISA requests.
- Ported `POST /threat/sync-cloud-status` with concurrent bounded polling of all configured provider feeds, outage reconciliation/resolution, US-region and future-maintenance filtering, and Microsoft 365 feed freshness/status updates.
- Latest no-cache C# Docker build passes all 200 tests (175 application, 25 API). HTTP smoke checks cover the Cloud Services/Manually Sync Data denial; feed parsing, filtering, persistence, deduplication, and Microsoft 365 freshness are tested with local HTTP fixtures.
- Ported `POST /threat/fetch-crime-data` with bounded Little Rock CAD fetches, Central-time normalization, bounded ArcGIS LRU geocoding, duplicate-ID retention, seven-day pruning, and at-most-once perimeter alert delivery through the active sender.
- Latest no-cache C# Docker build passes all 201 tests (176 application, 25 API). HTTP smoke checks cover the Perimeter Crime/Manually Sync Data denial; fake CAD/ArcGIS/SMTP tests cover insert dedupe, pruning, proximity messages, and delivery marking without live provider calls.
- Ported `POST /threat/fetch-feeds` with bounded concurrent RSS downloads, seven-day link filtering, keyword scoring, source category/IOC extraction, transactional article/IOC persistence, and 24-hour near-title deduplication.
- Latest no-cache C# Docker build passes all 207 tests (182 application, 25 API). HTTP smoke checks cover RSS Triage/Manually Sync Data denial; feed parsing, scoring, categorization, IOC extraction, persistence, and deduplication use local test fixtures without live feed requests.
- Ported Operational Email template/reference reads, administrator-only template default changes and signature management, and default-template seeding with the existing 11 template definitions.
- Latest no-cache C# Docker build passes all 209 tests (184 application, 25 API). HTTP smoke checks cover page/admin denial, catalog/reference reads, default updates, and signature create/update/deactivate; no SMTP calls were made.
- Ported immediate `POST /api/v1/operational-email/send` with bounded field/attachment validation, rendered template and signature snapshots, latest-shift Morning Reports, successful-source linking, per-company Fiber routing, circuit-scoped BCC copies, SMTP-envelope-only BCC handling, and separate persisted delivery outcomes.
- Added command, SQLite snapshot/source-history, sender, and controller response/request tests. The latest no-cache C# Docker build passes 217 tests (190 application, 27 API); SMTP delivery uses fakes/disabled settings and no live messages were sent.
- Ported persistent Operational Email scheduling, listing/cancellation, delivery history/detail, and grouped sent-source selectors. Recurrences use America/Chicago wall time with DST gap/overlap handling; scheduled messages retain signatures and attachments in SQLite.
- Latest no-cache C# Docker build passes 221 tests (193 application, 28 API). Tests cover recurrence DST behavior, schedule/history/source persistence and cancellation, and API request/response contracts; no live SMTP was used.
- Ported the due Operational Email queue processor and added a C# Worker host/image. It atomically claims due rows, recovers sends stuck over 20 minutes, refreshes Morning Report text at delivery time, and records each recurring result before advancing its Central-time run.
- Latest no-cache Worker Docker build passes 222 tests (194 application, 28 API) and publishes the API and Worker targets. Queue tests use a fake sender; no live SMTP was used.
- Ported the administrator-only Danger Zone delete/nuke/maintenance routes and the explicit `Tab: Settings -> Danger Zone` plus `Action: Clear AIOps Data` RCA event/alert actions. Table clearing remains allowlisted; site contacts clear with their parent sites.
- Latest no-cache C# Docker build passes 224 tests (196 application, 28 API), including SQLite Danger Zone cleanup and retention checks.
- Ported AES-256-GCM full SQLite backups, key rotation reads, three-file scheduled retention, staged-package authentication/checksums/integrity validation, streaming downloads, credential invalidation, rollback-safe restore, and the legacy settings/model/database import tools.
- Restore coordination gates API requests and API background writers, closes WebSocket clients, drains in-flight C# Worker jobs, publishes a 24-hour progress capability, and resumes a pending restore after API restart. The encrypted C# restore endpoint accepts current-head packages; use `tools/offline-python/upgrade_backup.py` to migrate and repackage older encrypted snapshots before staging them. Staging now rejects older revisions immediately with that tool path.
- Ported the authenticated `/ws` endpoint with AIOps page/Active Board authorization, 30-second and per-message session revalidation, site-filtered dashboard pushes/commands, bounded messages, and restore-aware disconnects. AIOps mutations now publish immediate board refresh events.
- Added the C# scheduler for all 21 persisted jobs, with runtime revision reload, single-flight job execution, ordered startup runs, Central-time daily/weekly schedules, and Worker restore-drain status. This includes the weekly encrypted backup, NWS/telemetry, article enrichment, maintenance expiry, and tiered alert escalation handlers.
- Latest no-cache C# Worker Docker build passes 262 tests (228 application, 34 API), including scheduler DST/revision behavior, telemetry fixtures, article URL safety, tiered ticket/page decisions, backup restore, and WebSocket authorization/restore closure. Tests use fake SMTP and HTTP providers.
- Ported the standalone SolarWinds webhook host with bounded payload reads/queueing, HMAC timestamp/replay validation, normalization, SQLite alert/timeline persistence, readiness gating, and restore-aware writer status. Resolutions use the mapped site when known and preserve same-node fallback for unknown sites.
- The no-cache C# Webhook Docker build passes 269 tests (229 application, 40 API). Runtime smoke checks confirmed liveness, 503 submission while the database is not ready, then successful queueing and SQLite alert/timeline persistence against a temporary minimal SQLite fixture with the current revision marker. No SMTP or external integrations were used.
- Ported all Keyword Analysis reads plus action-protected recategorization to the C# API, with persisted SQLite analytics and the frontend's snake-case response contracts. All eight Keyword Analysis reads and recategorization returned 200 through the LAN frontend/API proxy.
- Added isolated `compose.dev-c.yaml` and made it the default through tracked `compose.yaml`: project `noc-ifc-dev-c`, C# API/Worker/Webhook, the unchanged React frontend, main-compatible host ports 8101/8100/8501 plus optional Vite HMR on 5173, and only `./data-dev-c` storage. Nginx uses the host-gateway proxy so this stack works with Docker's built-in bridge and does not consume another address-pool subnet. All four ports publish on host interfaces for this dev setup; the Python runtime Compose/Docker files have since been removed from this branch.
- Default and `dev`-profile Compose validation passes. A no-cache Compose build and runtime-image inspection confirmed the images contain no Python runtime; fresh `data-dev-c` preparation reached Alembic head `20261125_0025` without copying existing data. The default stack passed API readiness, webhook health, production/Vite frontend health, and login/logout smoke checks through LAN Nginx. The current backend build passes 294 .NET tests (237 application, 57 API). The webhook rejects unsigned POSTs because no local HMAC secret is set.
- Added a host-side `upgrade_backup.py` that migrates an older encrypted package in a temporary database and writes a new current-head package without touching the source or active database. A temporary `20261123_0023` backup upgraded, validated, and round-tripped at `20261125_0025`; C# staging rejects old-head packages before saving them.
- Restored the legacy `/settings/users`, `/admin/lists`, role, display-user, invite, and assisted-reset URL aliases. The C# API now applies `CORS_ORIGINS`, returns FastAPI-style 422 validation errors, and filters IOC IPs using the Python 3.11 special-use ranges.
- The C# API publishes OpenAPI at `/openapi/v1.json`; `tools/offline-python/compare_api_routes.py` compares HTTP method/path shapes against a saved Python OpenAPI schema from `origin/dev`. The last comparison found 219 Python operations, 214 C# operations, and no route gaps after the five intentionally retired ML/feedback operations. Placeholder parameter names are normalized during this comparison.
- The Worker started public-feed/telemetry jobs; IODA timed out while retaining existing data. No SMTP, LLM, or Elastic credentials/destinations were configured in the fresh database or local environment.
- The C# stack is the only Compose project on `dev-c`. The Python API, scheduler, webhook, worker/service modules, root runtime image, and runtime dependencies are removed; only host-side migration/bootstrap and backup-maintenance support remains. Manual frontend/workflow review and broader production cutover remain separate gates.
- Commit [`fad0e93`](https://github.com/PrestonWest87/NOC_IFC/commit/fad0e9367a949a3b6d0cc32d5d62204bffee21ed) made these changes:
  - Raised new BCrypt hashes to work factor 13 while retaining BCrypt's per-hash salt.
  - Prevented negated SolarWinds status text from resolving alerts.
  - Recorded interrupted, unattempted Operational Email deliveries.
  - Streamed legacy SQLite imports.
  - Batched RSS persistence per feed with bounded fuzzy deduplication.
  - Removed duplicate DI registrations.
- `docker compose -f compose.dev-c.yaml build api worker webhook` passes with 294 backend tests, and `git diff --check` passes. These images were built but the running containers were not recreated.
- Per owner direction, authentication/session, recovery-link, network-access, webhook-security, data-export, and retention changes remain paused pending policy decisions.

The legacy database column is intentionally retained for compatibility. No database cleanup, schema change, or cross-branch merge is included in this conversion slice.

## EF Core schema ownership (2026-12-01)

Implemented on `feature/ef-core-persistence` (branched from `dev-c`). The goal is to remove the remaining Python technical debt while keeping the live production database, created and managed by the Python/Alembic stack, working without changes.

- **Model:** `NocIfcDbContext` and 45 entities were scaffolded from the Alembic `20261125_0025` schema. A hand-written partial keeps EF writes in the existing storage conventions: `yyyy-MM-dd HH:mm:ss.ffffff` dates, 153 app-side defaults and 4 on-update timestamps from `contracts/column_defaults.json` (exported once from the SQLAlchemy models), rowid-alias keys, inline unique constraints, and declared foreign-key indexes only.
- **Baseline:** `Baseline_Alembic_20261125_0025` recreates the Alembic schema exactly. It was hand-edited to remove EF's `AUTOINCREMENT`, and a normalized `SchemaSnapshot` comparison against the embedded Alembic snapshot runs in the tests.
- **Adoption:** `DatabaseMigrator` verifies an Alembic `20261125_0025` database against the snapshot, then records the baseline as applied. No table, row, or `alembic_version` change is made. Other revisions and unknown schemas are refused untouched.
- **Hosts:** `NocIfc.Migrator` is the Compose `migrate` service. It migrates, enables WAL, and seeds (port of `bootstrap.py`, verified to produce the same roles, feeds, keywords, and configuration), and offers `restore <package> --maintenance-confirmed`. API/Worker/Webhook readiness requires the latest EF migration. Backup staging and restore migrate the extracted database, so Python-era packages restore directly.
- **Removed:** `migrations/`, `src/core/`, `src/models/`, `tools/offline-python/`, `alembic.ini`, and their documentation pages.
- **Verification:** 307 .NET tests and the backend Docker build pass. The Compose stack adopted a live-shaped Alembic database (schema identical before and after; API/Webhook ready; admin login with the Python-created hash). An offline restore of a Python-era backup succeeded. The Python `main` release still started and read all data on an adopted copy, so adoption stays reversible until the first schema-changing EF migration.
- **Open:** The raw-SQL stores still issue SQL directly against the same tables; moving them to EF is incremental follow-up work. Databases or backups older than Alembic `20261125_0025` must be upgraded with the final Python release before adoption.
