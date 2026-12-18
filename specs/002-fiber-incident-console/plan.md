# Implementation Plan: Fiber Incident Console

**Branch**: `002-fiber-incident-console` | **Date**: 2026-12-11 | **Spec**: [spec.md](spec.md)

**Input**: Feature specification from `specs/002-fiber-incident-console/spec.md`

## Summary

Add an incident-specific vertical slice to the current C# modular monolith and React/Vite SPA. It saves incident, crew, affected-span, timeline, communication, and closure state in SQLite; configures a read-only SQL Server source in Settings → Application Settings; discovers columns for manually entered point/cable tables; and maps those columns to ICM roles. The existing MapLibre/Deck.gl console, route-range restoration, reviewed Operational Email updates, factual closure brief, and KMZ archive continue to use saved incident snapshots. The test environment uses mocked SQL clients and never connects to production. Runtime network reads remain fail-closed until the actual SQL geometry and cable endpoint topology are verified from the intended schema. New schema changes are additive EF Core migrations. No new host, project, or frontend mapping dependency is required.

## Technical Context

**Language/Version**: .NET SDK 10.0.100 / C#; React 18.3.1; TypeScript 7.0.2; Vite 8.4.1.

**Primary Dependencies**: ASP.NET Core MVC, EF Core, SQLite, `Microsoft.Data.SqlClient` for read-only SQL Server setup metadata, the existing Application Settings/secret-safe integration path, React Query 5.100.11, MapLibre GL 6.11.2, Deck.gl 9.4.0, and the existing Operational Email sender/history. KMZ uses .NET `XmlWriter` and `ZipArchive`.

**Storage**: Shared SQLite database. Add incident-owned records and SQL Server connection/table-mapping columns through forward EF Core migrations and update the model snapshot. SQL passwords are write-only; ordinary settings reads return only `PasswordConfigured`. Legacy `gis_links_json`/`gis_credential_json` columns remain untouched for compatibility but are no longer used by the current UI/provider. Persist source route and reference-value snapshots so incident history survives upstream edits. Store bounded KMZ bytes with incident artifacts so existing full SQLite backup/restore covers them. Do not edit the Alembic baseline or its embedded schema.

**Testing**: `dotnet test NocIfc.sln` for Domain/Application/store/migration and API authorization/contract tests; `npm run build` and `npm run lint` from `web/`; focused SQL metadata tests use fakes and assert the SQL surface contains only `SELECT 1` and parameterized `INFORMATION_SCHEMA.COLUMNS` reads. Never connect this test environment to the production SQL Server. Browser/quickstart verification covers database settings, column mapping, ICM incident management, email draft review, KMZ archive, and history. Runtime route/map testing is deferred until the intended source schema and topology are validated. The web project has no existing unit-test script, so browser verification is required for end-to-end UI behavior.

**Target Platform**: Existing Linux Docker Compose deployment. Keep `dev`'s `noc-ifc-dev`/`./data-dev` isolated from `dev-c`'s `noc-ifc-dev-c`/`./data-dev-c`.

**Project Type**: Existing C# modular monolith with React/Vite SPA.

**Performance Goals**: Refresh the compact active-board snapshot every 3 seconds to meet the spec's 5-second user-visible update target. SQL setup connection tests and column discovery are bounded to 10 seconds; metadata responses return at most 500 columns and no table row values. Future runtime point/cable reads must be viewport/route scoped and bounded to 20 MiB and 5,000 features; incomplete results are rejected rather than partially rendered. Convert configured source geometry to 2D WGS 84 before publishing RFC 7946 GeoJSON. Cap each stored KMZ at 20 MiB.

**Constraints**: The fiber source is a separately configured SQL Server, not the ArcGIS REST service. Connection input is limited to server name, explicit IP, named instance or optional TCP port, optional catalog, SQL username, and a write-only password; arbitrary connection strings and SQL text are not accepted. TLS is mandatory with certificate validation; `ApplicationIntent=ReadOnly` is set and the source login must be read-only. IFC exposes only `SELECT 1` for connection testing and parameterized `INFORMATION_SCHEMA.COLUMNS` reads during setup; no insert/update/delete/DDL path is implemented. Table/schema names are entered manually and column mappings are per point/cable table. The actual spatial representation and topology columns are not known until the operator inspects metadata; runtime map/route access remains fail-closed until these are confirmed. Keep production credentials and geometry out of version control. The existing AIOps WebSocket is not reused. New incident page/actions are not granted automatically to existing custom roles or the default analyst role.

**Scale/Scope**: One NOC's configured SQL Server source, up to ten point/cable table mappings, active and closed incident records, and route-level span data. Active polling returns summaries and status overlays only; detailed history and KMZ are loaded on demand. Future route and viewport-layer results are limited to 5,000 features/20 MiB; larger or incomplete results are reported as unavailable rather than partially rendered.

**Database Egress Policy**: The SQL Server target comes from a settings-manager-only form, not a free-form connection string. Require a literal unicast IP and a validated server name/instance/port; reject loopback, link-local, multicast, and unspecified addresses while allowing the operator's internal network. Use TLS certificate validation and SQL Browser only for the selected named instance. Never log the connection string or password.

**Database Access**: Use SQL Authentication with a SQL login that has only `SELECT` and required metadata visibility on approved tables. The server-side provider has no generic SQL execution surface and only constructs the connection string with `SqlConnectionStringBuilder`. Database/catalog may be omitted to use the login's default. No actual production connection is made from the test environment.

## Constitution Check

*GATE: Must pass before Phase 0 research. Re-check after Phase 1 design.*

### Pre-research gate

| Principle | Result | Basis |
|---|---|---|
| I. Operational Integrity and Data Preservation | PASS | Additive schema only; snapshot source/reference values; closure and failed KMZ/email outcomes retain incident history; artifacts stay within the backed-up database. |
| II. Authorization at Every Server Boundary | PASS | Add a page grant and separate create/manage/close/send actions; SQL connection/mapping setup uses `settings.application.manage`; passwords are write-only. |
| III. Bounded and Resilient Integrations | PASS | SQL connection and metadata calls are bounded, use fixed read-only queries, and sanitize errors; runtime geometry/topology remains gated until schema inspection; closure and incident updates survive source or mail failures. |
| IV. Explicit Contracts and Compatibility | PASS | Add a shared permission contract, SQL Server settings/metadata contract, API contract, and forward EF migrations; preserve Domain → Application → Infrastructure → host boundaries and the immutable baseline. |
| V. Verifiable Changes and Operational Observability | PASS | Plan includes migration, permission, failure-path, GeoJSON, KMZ, email-delivery, frontend-build, and browser checks; incident timeline and delivery outcomes provide operator evidence. |

**Gate note**: The SQL Server setup contract is defined, but the actual database/catalog, table schemas, spatial representation, and cable endpoint topology are pending operator inspection. Use mocked metadata/connection results in this test environment; do not connect to production. Runtime network reads remain disabled until the mapped geometry and topology can be validated in the intended environment.

## Project Structure

### Documentation (this feature)

```text
specs/002-fiber-incident-console/
├── plan.md
├── research.md
├── data-model.md
├── quickstart.md
├── contracts/fiber-incidents.md
└── tasks.md              # Phase 2 output; not created by this command
```

### Source Code (repository root)

```text
src/
├── NocIfc.Domain/FiberIncidents/
├── NocIfc.Application/Abstractions/FiberIncidents/
├── NocIfc.Application/Features/FiberIncidents/
├── NocIfc.Application/Features/Settings/OperationalIntegrationSettingsCommands.cs
├── NocIfc.Infrastructure/Integrations/FiberIncidents/
├── NocIfc.Infrastructure/Persistence/EntityFramework/Entities/
├── NocIfc.Infrastructure/Persistence/EntityFramework/Migrations/
├── NocIfc.Infrastructure/Persistence/Sqlite/SqliteFiberIncidentStore.cs
├── NocIfc.Api/Controllers/FiberIncidentsController.cs
└── NocIfc.Api/Controllers/ApplicationSettingsController.cs
web/src/
├── pages/FiberIncidentPage.tsx
├── pages/fiber-incidents/
├── pages/admin/ApplicationSection.tsx
└── pages/admin/FiberNetworkDatabasePanel.tsx
contracts/permission_catalog.json
qa/
├── NocIfc.Application.Tests/
└── NocIfc.Api.Tests/
```

**Structure Decision**: Keep incident rules and commands in the existing projects; introduce no new service or host. Use one Application-owned `IFiberIncidentStore`; the SQL Server setup uses a separate Application settings store and `ISqlServerReadOnlyMetadataClient` infrastructure adapter. Add three nullable `SystemConfig` fields via an additive EF migration. `GET /fiber-network-database` reads the saved target/table mappings; connection updates, tests, column discovery, and table updates require `settings.application.manage`. The connection test executes only `SELECT 1`; discovery executes a parameterized column metadata `SELECT`. The UI manually accepts schema/table names, loads columns, and maps ICM roles plus optional selected fields. The external password is write-only and SQL connection errors are sanitized. Runtime SQL feature reads remain disabled until actual geometry and topology mappings are confirmed. The frontend reuses `PageShell`, React Query, `MapContainer`, and Deck.gl; preserve existing `ConusMap` defaults for other pages. Runtime database geometry is not committed as production data.

### Post-design gate

| Principle | Result | Design evidence |
|---|---|---|
| I. Operational Integrity and Data Preservation | PASS | `data-model.md` retains route/circuit snapshots, append-only timeline, delivery outcomes, closure brief, and KMZ state; additive migration preserves existing records. |
| II. Authorization at Every Server Boundary | PASS | `contracts/fiber-incidents.md` separates incident page/actions from the broad Operational Email page; connection, test, discovery, and mapping mutations require `settings.application.manage`, and passwords are never returned. |
| III. Bounded and Resilient Integrations | PASS | SQL connection and metadata operations are bounded/read-only; configured table names are parameters during discovery; invalid mappings are rejected; runtime geometry/topology stays fail-closed until confirmed; KMZ is capped/retryable; email failures retain drafts/results. |
| IV. Explicit Contracts and Compatibility | PASS | API, SQL table-mapping JSON, read-only provider port, `SystemConfig` EF schema, permission catalog, and frontend route have canonical contracts; changes use forward migrations and preserve the baseline. |
| V. Verifiable Changes and Operational Observability | PASS | `quickstart.md` defines migration, fake SQL connection/column discovery, password redaction, invalid-config preservation, authorization, pending-route state, email failure, KMZ recovery, build, browser validation, and the separate SC-003 operator usability protocol. |

**Post-design gate note**: No constitution violations or additional-project/dependency exceptions are required. The point/cable role mappings, spatial-column/coordinate modes, and from/to node roles are in the spec/model/contract. The SQL test client is read-only and uses fixture connections during development; the test checkout never accesses the production database. The runtime ICM network provider remains pending real schema inspection.

## Delivery Sequencing

- **Fixture-backed US1**: Complete shared foundations and US1, then validate creation, pending state, and route rendering against a fake network provider. This is a testable development slice, not a live operational release.
- **Database-source readiness**: US5 provides the operator SQL Server settings UI/API. Runtime routes remain disabled until the actual table geometry and cable endpoint topology are mapped and verified in the intended environment.
- **Shared store/API ownership**: Application owns one `IFiberIncidentStore`. Finalize each story's Application port methods/result DTOs before its SQLite adapter. Serialize the shared store/controller work in US2 → US3 → US4 → US6 order; serialize EF context/migration/model-snapshot work in US1 → US4 → US6 order, and update the database-source and closure sections of `contracts/fiber-incidents.md` sequentially. Parallelize only independent UI or QA files after each contract is stable.

## Complexity Tracking

No constitution violations. No additional project, host, or third-party dependency is proposed.
