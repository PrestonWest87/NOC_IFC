---
description: "Implementation tasks for Fiber Incident Console"
---

# Tasks: Fiber Incident Console

**Input**: Design documents from `specs/002-fiber-incident-console/`

**Prerequisites**: [plan.md](plan.md), [spec.md](spec.md), [research.md](research.md), [data-model.md](data-model.md), [contracts/](contracts/)

**Verification**: Use the tracked xUnit projects under `qa/`, `dotnet test NocIfc.sln`, and frontend build/lint/browser checks. The separate `tests/` directory is local-only and MUST NOT be staged or re-added unless requested. Do not connect this test environment to the production SQL Server or send live email during fixture-based checks.

**Organization**: Tasks are grouped by the six user stories so each story has its own goal, independent test, implementation, and verification work. Shared permission/provider/settings foundations are completed first.

## Format: `[ID] [P?] [Story?] Description`

- **[P]**: Can run in parallel with another task in the same phase because it uses different files and has no dependency on that task.
- **[Story]**: Required user-story label: `[US1]` through `[US6]`.
- Include exact file paths in task descriptions. `data-model.md` plus each exact `Entity.field` is the canonical constrained-field citation.

## Path Conventions

- **Backend**: `src/NocIfc.Domain/`, `src/NocIfc.Application/`, `src/NocIfc.Infrastructure/`, and `src/NocIfc.Api/`.
- **Frontend**: `web/src/`.
- **Tests**: `qa/NocIfc.Application.Tests/` and `qa/NocIfc.Api.Tests/`; do not use local-only `tests/`.
- **Shared contracts and docs**: `contracts/`, `specs/002-fiber-incident-console/`, and `Documentation/`.
- Keep the Alembic adoption baseline and embedded schema unchanged; use forward EF Core migrations only.

---

## Phase 1: Setup (Feature Integration)

**Purpose**: Feature-specific setup within the existing solution. Do not initialize the project or recreate infrastructure that already exists.

No tasks are required: the C# solution, React/Vite SPA, SQLite/Migrator workflow, MapLibre/Deck.gl dependencies, and tracked test projects already exist. The plan adds no host, project, package, Compose stack, or global configuration mechanism.

---

## Phase 2: Foundational (Blocking Prerequisites)

**Purpose**: Establish shared authorization, the normalized network-source boundary, and safe legacy/database settings before story work.

**⚠️ CRITICAL**: All stories depend on these shared contracts. Fiber network source settings are shared between the Application Settings UI and the future runtime provider; US5 delivers the SQL Server setup/column-mapping flow.

- [X] T001 [P] Add `page.fiber-incidents` plus `fiber.incidents.create`, `fiber.incidents.manage`, `fiber.incidents.close`, and `fiber.incidents.communications.send` to `contracts/permission_catalog.json`, with the existing display keys; keep them out of default analyst/custom-role grants in `src/NocIfc.Infrastructure/Persistence/EntityFramework/DatabaseSeeder.cs`.
- [X] T002 [P] Define the normalized read-only network-source port and route/layer DTOs in `src/NocIfc.Application/Abstractions/FiberIncidents/IFiberNetworkProvider.cs` and `src/NocIfc.Application/Abstractions/FiberIncidents/FiberNetworkModels.cs`, including stable feature IDs, ordered spans, endpoint IDs, RFC 7946 geometry, nullable measured meters, source revision, source identity, and distinct unavailable/invalid/disconnected/ambiguous/over-limit outcomes.
- [X] T003 [P] Preserve the existing legacy GIS settings columns/migration unchanged and add nullable SQL Server connection, write-only password, and point/cable mapping properties plus a forward migration through `src/NocIfc.Infrastructure/Persistence/EntityFramework/Entities/SystemConfig.cs`, `src/NocIfc.Infrastructure/Persistence/EntityFramework/NocIfcDbContext.cs`, `src/NocIfc.Infrastructure/Persistence/EntityFramework/Migrations/`, and `src/NocIfc.Infrastructure/Persistence/EntityFramework/Migrations/NocIfcDbContextModelSnapshot.cs`. Do not edit the Alembic baseline or embedded schema. Cite `data-model.md` fields `SystemConfig.fiber_network_database_config_json`, `SystemConfig.fiber_network_database_password`, `SystemConfig.fiber_network_database_tables_json`, `SystemConfig.updated_at_utc`, and `SystemConfig.updated_by`.
- [X] T004 Add `IFiberNetworkDatabaseSettingsStore`, `FiberNetworkDatabaseSettingsCommands`, and `SqliteFiberNetworkDatabaseSettingsStore` for bounded connection/table reads and writes, write-only password retention/clear semantics, server/table/mapping validation, and explicit SQL metadata operations. Keep SQL metadata reads parameterized and separate from settings reads/saves; retain legacy GIS storage only for compatibility. Cite the SQL Server fields in `data-model.md` and test the connection and mapping workflows without a live production connection.
- [X] T005 [P] Extend `qa/NocIfc.Application.Tests/EntityFrameworkMigrationTests.cs` to verify the additive SQL Server settings migration on fresh and existing compatible databases without editing the baseline migration or `alembic_20261125_0025.schema`.
- [X] T006 [P] Add tests for the legacy GIS settings compatibility commands/store in `qa/NocIfc.Application.Tests/GisLinkSettingsCommandsTests.cs` and `qa/NocIfc.Application.Tests/SqliteGisLinkSettingsStoreTests.cs`; this configuration is no longer used by the current UI or runtime network source.
- [X] T007 [P] Extend `qa/NocIfc.Api.Tests/PermissionCatalogTests.cs` to verify the new page/actions are catalogued and the default analyst role receives no new incident grants.
- [X] T008 [P] Add reusable in-memory network-source fixtures in `qa/NocIfc.Application.Tests/FiberNetworkFixtures.cs` for point/cable role mappings, synthetic subtype codes, source WKID, connected/disconnected route results, unavailable responses, malformed geometry, and over-limit responses; exercise zero/null source lengths as unknown and validate the source snapshot fields in `data-model.md`.

**Checkpoint**: Shared permissions, normalized network DTOs, legacy settings compatibility, and fixture data are ready. No user story may add a second network-source contract or outbound-mail sender.

---

## Phase 3: User Story 1 - Open a fiber incident and locate its route (Priority: P1) 🎯 MVP

**Goal**: Create an active incident from the top-right dialog, preserve its starting details, and show its confirmed splice-to-splice fiber route in red without roadways.

**Independent Test**: Configure a company and name-only crew type; with a connected two-span source fixture, an authorized user creates an incident with a counted group, roster lead names, and a valid group contact, then sees saved A/Z/splice/contact/circuit/staffing details and its red route. With the source unavailable, creation succeeds in pending state without invented geometry; a source-confirmed invalid route is rejected while form values remain available for correction.

### Implementation

- [X] T009 [P] [US1] Add and validate `FiberIncident` and `IncidentCircuitSnapshot` domain records in `src/NocIfc.Domain/FiberIncidents/FiberIncident.cs` and `src/NocIfc.Domain/FiberIncidents/IncidentCircuitSnapshot.cs`; follow `data-model.md` fields `FiberIncident.id`, `FiberIncident.status`, `FiberIncident.started_at_utc`, `FiberIncident.a_location`, `FiberIncident.z_location`, `FiberIncident.start_splice_id`, `FiberIncident.end_splice_id`, `FiberIncident.on_site_contact_name`, `FiberIncident.on_site_contact_phone`, `FiberIncident.on_site_contact_email`, `FiberIncident.route_state`, `FiberIncident.route_retrieved_at_utc`, `FiberIncident.route_source_revision`, `FiberIncident.created_at_utc`, `FiberIncident.created_by`, `FiberIncident.updated_at_utc`, `FiberIncident.closed_at_utc`, `FiberIncident.closed_by`, `IncidentCircuitSnapshot.id`, `IncidentCircuitSnapshot.incident_id`, `IncidentCircuitSnapshot.source_directory_id`, `IncidentCircuitSnapshot.circuit_network_order_id`, `IncidentCircuitSnapshot.company`, `IncidentCircuitSnapshot.a_location`, `IncidentCircuitSnapshot.z_location`, and `IncidentCircuitSnapshot.display_order`.
- [X] T010 [P] [US1] Add route/span snapshot records in `src/NocIfc.Domain/FiberIncidents/IncidentSection.cs`, `src/NocIfc.Domain/FiberIncidents/IncidentRouteSnapshot.cs`, `src/NocIfc.Domain/FiberIncidents/IncidentRouteSpan.cs`, and `src/NocIfc.Domain/FiberIncidents/IncidentRoutePoint.cs`; follow `data-model.md` fields `IncidentSection.id`, `IncidentSection.incident_id`, `IncidentSection.gis_span_id`, `IncidentSection.name`, `IncidentSection.from_node_id`, `IncidentSection.to_node_id`, `IncidentSection.geometry_geojson`, `IncidentSection.measured_length_m`, `IncidentSection.restoration_state`, `IncidentSection.restored_at_utc`, `IncidentSection.restored_by`, `IncidentSection.source_revision`, `IncidentRouteSnapshot.id`, `IncidentRouteSnapshot.incident_id`, `IncidentRouteSnapshot.kind`, `IncidentRouteSnapshot.start_splice_id`, `IncidentRouteSnapshot.end_splice_id`, `IncidentRouteSnapshot.route_state`, `IncidentRouteSnapshot.retrieved_at_utc`, `IncidentRouteSnapshot.source_revision`, `IncidentRouteSnapshot.source_link_id`, `IncidentRouteSnapshot.source_link_name_snapshot`, `IncidentRouteSnapshot.total_measured_length_m`, `IncidentRouteSpan.route_snapshot_id`, `IncidentRouteSpan.incident_section_id`, `IncidentRouteSpan.sequence`, `IncidentRoutePoint.id`, `IncidentRoutePoint.route_snapshot_id`, `IncidentRoutePoint.incident_id`, `IncidentRoutePoint.gis_feature_id`, `IncidentRoutePoint.kind`, `IncidentRoutePoint.name`, `IncidentRoutePoint.on_span_id`, `IncidentRoutePoint.sequence`, `IncidentRoutePoint.geometry_geojson`, and `IncidentRoutePoint.source_revision`.
- [X] T011 [P] [US1] Add company, crew-type, counted crew-group, and creation-timeline domain records in `src/NocIfc.Domain/FiberIncidents/IncidentCompany.cs`, `IncidentCrewType.cs`, `IncidentCrewGroup.cs`, and `IncidentTimelineEntry.cs`; follow the current `data-model.md` fields and group snapshot/milestone invariants. The prior identity/assignment domain records are retired.
- [X] T012 [US1] Add EF entities and mappings for company, crew type, and crew group in `src/NocIfc.Infrastructure/Persistence/EntityFramework/Entities/`; keep the original migration-owned identity/assignment tables unchanged but inactive; add forward migrations and update the EF model snapshot from the current `data-model.md`. `MoveCrewTypeContactsToIncidentGroups` copies each saved type contact to every matching existing group before dropping the type columns.
- [X] T013 [P] [US1] Add the incident persistence port and create/detail use cases in `IFiberIncidentStore.cs` and `FiberIncidentCommands.cs`; snapshot configured-source start/end splice IDs, selected circuits, initial counted groups (type/company labels, counts, roster names, and group-specific lead contacts), and route provenance; save valid incidents as `PENDING` when source/geometry/topology is unavailable or unverified; and reject source-confirmed invalid/disconnected/ambiguous routes without discarding entered values.
- [X] T014 [US1] Implement atomic incident creation/detail persistence in `SqliteFiberIncidentStore.cs`, including route/span/point membership, circuit/group/contact snapshots, creation timeline event, and non-sensitive global audit event in the same transaction; enforce unique `(incident_id, gis_span_id)` span state.
- [x] T015 [P] [US1] (Done as `SqlServerFiberNetworkProvider`; the source has no from/to node columns, so routes follow exact shared cable end coordinates. See its source doc.) Implement and register the read-only SQL Server `IFiberNetworkProvider` after the configured point/cable table geometry and topology mappings are verified. Use only parameterized SELECT queries and the saved table/role mappings; produce WGS 84 GeoJSON, derive routes only from explicit from/to node columns, bound results, and never write to the source database. Use mocked SQL connections only; do not connect this test environment to production.
- [X] T016 [US1] Add create/detail/reference/network-layer REST contracts in `src/NocIfc.Api/Contracts/FiberIncidentContracts.cs` and `src/NocIfc.Api/Controllers/FiberIncidentsController.cs` for the endpoints in `contracts/fiber-incidents.md`; enforce the page/create permissions and map validation, conflict, unavailable, and unauthorized results to documented HTTP responses.
- [X] T017 [P] [US1] Add the protected page route, Active Incidents/Incident History and Companies & Crew Types tabs, and top-right Add Incident dialog; capture start time, original A/Z/splice points, required on-site contact method, circuit references, and optional initial counted groups with roster names and group-specific lead contacts using the REST contract and `data-model.md`.
- [X] T018 [P] [US1] Add the page-scoped roadless fiber map and page-local base-style control in `web/src/components/ConusMap.tsx` and `web/src/pages/fiber-incidents/FiberNetworkMap.tsx`, reusing the existing `MapContainer`; omit road layers only for this page, preserve existing caller defaults, keep incident colors independent of base style, convert/render normalized source geometry, and never draw an inferred path using `data-model.md` (`IncidentSection.geometry_geojson`, `IncidentSection.restoration_state`, `IncidentRoutePoint.kind`, `IncidentRoutePoint.geometry_geojson`).

### Verification

- [X] T019 [P] [US1] Add domain/use-case/SQLite/migration tests in `qa/NocIfc.Application.Tests/FiberIncidentCommandsTests.cs`, `qa/NocIfc.Application.Tests/SqliteFiberIncidentStoreTests.cs`, and `qa/NocIfc.Application.Tests/EntityFrameworkMigrationTests.cs` for valid creation, snapshots, pending source state, invalid route rejection, and the canonical fields in `data-model.md` (`FiberIncident.started_at_utc`, `FiberIncident.start_splice_id`, `FiberIncident.end_splice_id`, `IncidentSection.gis_span_id`, `IncidentSection.geometry_geojson`, `IncidentSection.measured_length_m`, `IncidentRoutePoint.kind`).
- [x] T020 [P] [US1] (Done in `SqlServerFiberNetworkProviderTests.cs`, plus opt-in `SqlServerFiberNetworkLiveTests.cs` against the local `qa/fiber-sql-fixture` container, never production.) Add mocked SQL-provider tests in `qa/NocIfc.Application.Tests/FiberNetworkProviderTests.cs` for mapped point/cable fields, geometry decoding/coordinate conversion, explicit from/to route ordering, zero/null measured lengths, read-only SQL, invalid/disconnected/ambiguous routes, and response bounds. Use fake connections only; assert no DML/DDL query is possible and never connect to the production SQL Server.
- [X] T021 [P] [US1] Add API contract/authorization tests in `qa/NocIfc.Api.Tests/FiberIncidentsControllerTests.cs` for authorized create/detail/reference reads, view-only create denial, invalid route rejection, pending-source success, and network-layer freshness/access outcomes.
- [ ] T022 [US1] Run the US1 create/map scenario from `specs/002-fiber-incident-console/quickstart.md` with the fake SQL-backed network provider and browser; verify the Active Incidents/Incident History tabs, Add Incident dialog, saved incident, and confirmed route within the 3-minute SC-001 target. Do not connect this test environment to production.

**Checkpoint**: User Story 1 creates an incident, preserves pending state safely, and shows a confirmed route without roadways.

---

## Phase 4: User Story 2 - Monitor active incidents and affected fiber (Priority: P1)

**Goal**: Show cross-incident counted-staffing/fiber totals, a rotating incident summary, and selectable red/yellow/green active overlays with a five-second update outcome.

**Independent Test**: Seed multiple active incidents with counted groups at different milestones, measured/unknown spans, restored sections, and an overlapping span; verify totals, rotation, map colors, selection, and updates visible to a second client within 5 seconds.

### Implementation

- [X] T023 [US2] Implement active-board aggregate/query rules for assigned/dispatched/deployed/incomplete group counts and company/type breakdowns, excluding Released groups from deployed and incomplete totals, plus unique active-span length, length-weighted restoration, and incomplete-measurement state.
- [X] T024 [US2] After T014 creates the initial store, T016 defines the controller surface, and T023 finalizes the active-board Application port/result contract, implement its active-board query in `src/NocIfc.Infrastructure/Persistence/Sqlite/SqliteFiberIncidentStore.cs` and wire the compact `GET /active-board` through `src/NocIfc.Api/Contracts/FiberIncidentContracts.cs` and `src/NocIfc.Api/Controllers/FiberIncidentsController.cs`; return totals, incident summaries, source freshness, and per-incident span overlays without loading full history or KMZ bytes. This is the first shared store/controller extension; finish it before US3's shared-file edits.
- [X] T025 [P] [US2] Build the top summary with affected lengths in miles/kilometers, 10-second incident rotation, crew breakdown, restoration percentage, manual incident selection, and 3-second React Query polling in `web/src/pages/FiberIncidentPage.tsx`, `web/src/pages/fiber-incidents/FiberNetworkMap.tsx`, and `web/src/pages/fiber-incidents/fiberIncidents.ts`; render unknown lengths as incomplete instead of zero.
- [X] T026 [P] [US2] Add selectable incident/span overlays, status legend, overlap behavior, and incident breakdown opening in `web/src/pages/fiber-incidents/FiberNetworkMap.tsx` and `web/src/pages/fiber-incidents/IncidentDetailDialog.tsx`; show unrepaired red, partially restored yellow, and fully restored green while keeping overlapping incidents independently selectable from `data-model.md` (`IncidentSection.gis_span_id`, `IncidentSection.geometry_geojson`, `IncidentSection.restoration_state`).

### Verification

- [X] T027 [P] [US2] Add aggregate tests for counted group metrics, Released-group exclusion, restored-span inclusion, unique-span deduplication, conflicting/unknown lengths, incident age, per-incident restoration, and incomplete-length reporting.
- [X] T028 [P] [US2] Add active-board API authorization/contract tests in `qa/NocIfc.Api.Tests/FiberIncidentsControllerTests.cs` for granted/denied access, summary totals, and incident-specific overlay status.
- [ ] T029 [US2] Run the US2 two-client board/map scenarios in `specs/002-fiber-incident-console/quickstart.md`; verify rotation and that an update made by one client is visible to the other within 5 seconds.

**Checkpoint**: User Story 2 reports accurate active totals and visible per-incident repair state independently of history and email.

---

## Phase 5: User Story 3 - Coordinate crews and record restoration (Priority: P2)

**Goal**: Configure company/type names separately, assign counted incident groups with roster names and group-specific lead contacts, record server-timestamped group milestones, add connected damage, restore any splice-to-splice range atomically, and retain a chronological timeline.

**Independent Test**: Configure a company and name-only type, add a counted group with roster names and its own valid lead contact to a seeded active incident, edit the contact, record ordered milestones including Released without Work completed, add connected damage, restore a multi-span range, and verify timeline, length-weighted progress, and detail-list refresh.

### Implementation

- [X] T030 [US3] Implement company/type/group validation and commands, including incident-specific group lead contacts, server-time milestone handling, connected additional-route creation, splice-range restoration, and append-only timeline commands; enforce the current `data-model.md` snapshot, uniqueness, count/roster/contact, ordering, and terminal-release rules.
- [X] T031 [US3] Add transactional company/type/group persistence, including per-group lead contacts, additional routes, range restoration, and timeline/audit writes; recheck dependent IDs and lifecycle constraints inside each transaction and preserve incident snapshots after configuration renames.
- [X] T032 [US3] Implement name-only company/type CRUD and group create/update/milestone HTTP routes with field-specific lead-contact 422 validation from `contracts/fiber-incidents.md`; require `fiber.incidents.manage` for writes, use only validated mapped source topology for added routes, and return no partial writes on invalid ranges.
- [X] T033 [P] [US3] Build company/type-name configuration without contacts, plus incident-group contact entry/editing with inline client/server validation errors, counted-group management, server-timestamp milestones, affected-route editing, restore-range selection, and timeline UI; refresh incident detail/board data after mutations.

### Verification

- [X] T034 [P] [US3] Add response-rule tests for name-only company/type CRUD, group-contact validation/normalization and persistence, snapshots, duplicate-group rejection, counts/roster, server timestamps, nondecreasing milestones, terminal release without work completion, connected added routes, detail reload of newly added damage, multi-span atomic restoration, invalid routes/ranges, length-weighted progress, unknown lengths, and append-only notes.
- [X] T035 [P] [US3] Add manage-response authorization and validation tests for denied roles, group contact errors on initial creation/assignment/update, name-only type configuration, configuration/group IDs, invalid milestones, disconnected additional routes, range endpoints, and note bounds.
- [ ] T036 [US3] Run the US3 group/restoration/timeline scenarios from `specs/002-fiber-incident-console/quickstart.md`; verify multiple spans change together and event order displays correctly in `America/Chicago`.

**Checkpoint**: User Story 3 coordinates crews and records connected restoration without losing incident or timeline history.

---

## Phase 6: User Story 4 - Prepare and send affected-party updates (Priority: P2)

**Goal**: Generate an editable factual draft, suggest recipients from linked Network Orders/Circuits, review the complete message, and send through the existing Operational Email service.

**Independent Test**: Link circuits for two companies, review the generated draft and recipient groups, simulate partial delivery failure, and verify per-company results and a retryable draft.

### Implementation

- [X] T037 [P] [US4] Add `IncidentCommunication` and `IncidentCommunicationDelivery` domain records in `src/NocIfc.Domain/FiberIncidents/IncidentCommunication.cs` and `src/NocIfc.Domain/FiberIncidents/IncidentCommunicationDelivery.cs`; follow `data-model.md` fields `IncidentCommunication.id`, `IncidentCommunication.incident_id`, `IncidentCommunication.created_by`, `IncidentCommunication.created_at_utc`, `IncidentCommunication.updated_at_utc`, `IncidentCommunication.subject`, `IncidentCommunication.body`, `IncidentCommunication.recipient_snapshot_json`, `IncidentCommunication.state`, `IncidentCommunicationDelivery.id`, `IncidentCommunicationDelivery.communication_id`, `IncidentCommunicationDelivery.company`, `IncidentCommunicationDelivery.recipient_snapshot_json`, `IncidentCommunicationDelivery.operational_email_id`, `IncidentCommunicationDelivery.delivery_id`, `IncidentCommunicationDelivery.status`, `IncidentCommunicationDelivery.sent_at_utc`, and `IncidentCommunicationDelivery.failure_detail`.
- [X] T038 [US4] After T012 creates the initial EF model and T037 defines communication/domain records, map the communication/delivery entities in `src/NocIfc.Infrastructure/Persistence/EntityFramework/Entities/IncidentCommunication.cs` and `src/NocIfc.Infrastructure/Persistence/EntityFramework/Entities/IncidentCommunicationDelivery.cs`, register them in `src/NocIfc.Infrastructure/Persistence/EntityFramework/NocIfcDbContext.cs`, add a forward migration under `src/NocIfc.Infrastructure/Persistence/EntityFramework/Migrations/`, and update `src/NocIfc.Infrastructure/Persistence/EntityFramework/Migrations/NocIfcDbContextModelSnapshot.cs` from `data-model.md`.
- [X] T039 [US4] After T031/T032 complete the response store/controller work and T038 creates the communication schema, implement factual drafts, Fiber contact suggestions, editable recipient snapshots, company grouping, send outcomes, and retry history in `src/NocIfc.Application/Features/FiberIncidents/IncidentCommunicationCommands.cs`; first finalize the required `IFiberIncidentStore` methods/result DTOs in `src/NocIfc.Application/Abstractions/FiberIncidents/IFiberIncidentStore.cs`, then implement those methods in `src/NocIfc.Infrastructure/Persistence/Sqlite/SqliteFiberIncidentCommunicationStore.cs` in sequence. Persist the draft before sending through `src/NocIfc.Application/Features/OperationalEmail/OperationalEmailSendCommands.cs`, enforce the existing 200,000-character request bound without a new recipient-count cap, preserve company-scoped circuit details, write communication timeline/non-sensitive global audit outcomes, sanitize failure details, and retain `IncidentCircuitSnapshot.circuit_network_order_id`, `IncidentCircuitSnapshot.company`, `IncidentCircuitSnapshot.a_location`, `IncidentCircuitSnapshot.z_location`, `IncidentCommunication.recipient_snapshot_json`, `IncidentCommunication.state`, `IncidentCommunicationDelivery.status`, and `IncidentCommunicationDelivery.failure_detail` as defined in `data-model.md`.
- [X] T040 [US4] After T039 completes the communication store work, add contact/draft/edit/send REST actions in `src/NocIfc.Api/Contracts/FiberIncidentContracts.cs` and `src/NocIfc.Api/Controllers/FiberIncidentsController.cs`; require `fiber.incidents.communications.send`, show reviewed recipients/content before sending, and do not require the broader Operational Email page grant.
- [X] T041 [P] [US4] Build the factual draft, recipient preview/edit, subject/body editor, send confirmation, grouped outcomes, and retry controls in `web/src/pages/fiber-incidents/IncidentEmailPanel.tsx`; keep sent snapshots immutable and show partial/failure outcomes.

### Verification

- [X] T042 [P] [US4] Add communication migration/application tests in `qa/NocIfc.Application.Tests/EntityFrameworkMigrationTests.cs` and `qa/NocIfc.Application.Tests/IncidentCommunicationCommandsTests.cs` using a fake sender for recipient suggestions, manual edits, company-only circuit details, uncapped recipient groups within the request bound, partial/failure delivery, and retry history; verify `data-model.md` fields `IncidentCommunication.subject`, `IncidentCommunication.body`, `IncidentCommunication.recipient_snapshot_json`, `IncidentCommunication.state`, `IncidentCommunicationDelivery.company`, `IncidentCommunicationDelivery.operational_email_id`, `IncidentCommunicationDelivery.delivery_id`, `IncidentCommunicationDelivery.status`, `IncidentCommunicationDelivery.sent_at_utc`, and `IncidentCommunicationDelivery.failure_detail`.
- [X] T043 [P] [US4] Add API tests in `qa/NocIfc.Api.Tests/FiberIncidentsControllerTests.cs` proving contacts/drafts/sends require the incident send action and do not require the Operational Email page grant.
- [ ] T044 [US4] Run the US4 preview, company-scope, partial-failure, retry, and under-two-minute workflow scenarios in `specs/002-fiber-incident-console/quickstart.md` with the test sender; do not send live email.

**Checkpoint**: User Story 4 sends reviewed updates through the existing sender and retains every grouped delivery result with its incident.

---

## Phase 7: User Story 5 - Configure SQL Server source (Priority: P2)

**Goal**: Let an authorized settings manager configure a read-only SQL Server connection, enter point/cable schema and table names, discover column metadata, and map source columns to ICM roles.

**Independent Test**: Use a fake SQL metadata client to configure a server, save a write-only password, discover point/cable columns, map required roles, and round-trip selected fields. Verify invalid target/mapping inputs are rejected, ordinary reads never return the password, and the SQL client exposes only read-only operations.

### Implementation

- [X] T045 [US5] Add SQL Server connection, connection-test, column-discovery, and table-mapping endpoints under `/api/v1/application-settings/fiber-network-database`; require the Settings & Admin page/Application Settings tab and `settings.application.manage` for test/discovery/writes. Persist connection details, the write-only password, and table mappings in additive `SystemConfig` columns; return no password. Connection test and metadata discovery execute only `SELECT 1` and parameterized `INFORMATION_SCHEMA.COLUMNS` reads.
- [X] T046 [P] [US5] Replace the old GIS panel in `ApplicationSection` with `web/src/pages/admin/FiberNetworkDatabasePanel.tsx`; configure server/IP/instance/optional port/catalog, SQL username/password, manually entered point/cable schema/table names, discovered columns, required ICM role mappings, optional fields, and point-kind mappings. Clearly mark the login read-only and preserve the password as write-only.

### Verification

- [X] T047 [P] [US5] Add focused tests for SQL connection-string safety, TLS/read-only options, schema/table validation, password redaction/retention, selected-column mappings, and parameterized metadata queries; update `EntityFrameworkMigrationTests.cs` for the additive database-settings columns.
- [X] T048 [P] [US5] Add `qa/NocIfc.Api.Tests/FiberNetworkDatabaseControllerTests.cs` for page/tab/action authorization, safe read responses, table discovery, and the metadata-only response contract.
- [ ] T049 [US5] Review the connection and column-mapping flow in the browser using fake SQL metadata. Do not connect this test environment to the production database; operator connection testing will happen in the intended environment with a read-only login.

**Checkpoint**: User Story 5 configures the SQL Server target and write-only password, tests with a SELECT-only request, discovers manually named table columns, and persists point/cable ICM mappings without a write-capable SQL operation.

---

## Phase 8: User Story 6 - Close and review an incident (Priority: P3)

**Goal**: Close with an explicit unresolved-work warning, retain a factual brief and KMZ when possible, and browse the complete record in Incident History.

**Independent Test**: Close one fully restored and one partially restored incident; verify both remain in history, active totals/overlays clear, unresolved spans/reason are preserved, available KMZ files contain valid root-level `doc.kml`, and an unavailable artifact can be retried after the fake source becomes available without changing closed incident/restoration state.

### Implementation

- [X] T050 [P] [US6] Add closure rules and the `IncidentArtifact` domain record in `src/NocIfc.Domain/FiberIncidents/FiberIncident.cs` and `src/NocIfc.Domain/FiberIncidents/IncidentArtifact.cs`; follow `data-model.md` fields `FiberIncident.closure_reason`, `FiberIncident.closure_brief`, `FiberIncident.closure_brief_generated_at_utc`, `FiberIncident.closed_at_utc`, `FiberIncident.closed_by`, `IncidentArtifact.id`, `IncidentArtifact.incident_id`, `IncidentArtifact.type`, `IncidentArtifact.status`, `IncidentArtifact.media_type`, `IncidentArtifact.filename`, `IncidentArtifact.content_bytes`, `IncidentArtifact.byte_count`, `IncidentArtifact.sha256`, `IncidentArtifact.generated_at_utc`, and `IncidentArtifact.source_revision`.
- [X] T051 [P] [US6] After T038 adds the communication schema, map `IncidentArtifact` in `src/NocIfc.Infrastructure/Persistence/EntityFramework/Entities/IncidentArtifact.cs`, register it in `src/NocIfc.Infrastructure/Persistence/EntityFramework/NocIfcDbContext.cs`, add a forward migration under `src/NocIfc.Infrastructure/Persistence/EntityFramework/Migrations/`, and update `src/NocIfc.Infrastructure/Persistence/EntityFramework/Migrations/NocIfcDbContextModelSnapshot.cs` using the canonical `data-model.md` artifact fields cited in T050. Keep shared context/migration/snapshot edits sequential; this task can run alongside T050 after T038 because the files are separate.
- [X] T052 [US6] After T039 finalizes the communication port additions and T050 defines the closure domain record, add closure/retry method-result DTOs to `src/NocIfc.Application/Abstractions/FiberIncidents/IFiberIncidentStore.cs` and implement explicit close confirmation, conditional closure reason, deterministic factual brief generation without an AI provider, KMZ creation from saved snapshots, and retry generation in `src/NocIfc.Application/Features/FiberIncidents/FiberIncidentClosureCommands.cs` and `src/NocIfc.Infrastructure/Integrations/FiberIncidents/IncidentKmzWriter.cs`. Retry uses saved geometry first; if it was unavailable at closure, query the currently verified network source using stored route endpoints and validated topology. Save only complete, bounded KMZ output with source revision/time; do not mutate closed route snapshots, restoration state, or lifecycle. Use .NET `XmlWriter`/`ZipArchive`, exclude contact/recipient data, and follow `data-model.md` (`FiberIncident.closure_reason`, `FiberIncident.closure_brief`, `FiberIncident.closed_at_utc`, `FiberIncident.closed_by`, `IncidentRouteSnapshot.start_splice_id`, `IncidentRouteSnapshot.end_splice_id`, `IncidentRouteSnapshot.route_state`, `IncidentRouteSnapshot.source_revision`, `IncidentSection.geometry_geojson`, `IncidentSection.measured_length_m`, `IncidentSection.restoration_state`, `IncidentArtifact.content_bytes`, `IncidentArtifact.byte_count`, `IncidentArtifact.sha256`, `IncidentArtifact.source_revision`, `IncidentTimelineEntry.event_type`).
- [X] T053 [US6] After T040 and T052 complete the communication controller and closure/retry Application contracts, add atomic close/history/artifact persistence and retry outcomes in `src/NocIfc.Infrastructure/Persistence/Sqlite/SqliteFiberIncidentClosureStore.cs`; retain unresolved work, the reason, timeline, communication results, and artifact state without rolling back closure when source/export fails, persist retry source revision/time and artifact bytes atomically, and never modify closed incident/restoration state during retry. Write closure/artifact timeline and non-sensitive global audit events transactionally using `data-model.md` (`FiberIncident.closure_reason`, `FiberIncident.closure_brief`, `FiberIncident.closed_at_utc`, `IncidentTimelineEntry.event_type`, `IncidentArtifact.status`, `IncidentArtifact.content_bytes`, `IncidentArtifact.source_revision`).
- [X] T054 [US6] After T045 updates the network-source settings contract and T053 completes closure persistence, add close/history/KMZ endpoints including `POST /{incidentId}/artifacts/kmz/retry` in `src/NocIfc.Api/Contracts/FiberIncidentContracts.cs` and `src/NocIfc.Api/Controllers/FiberIncidentsController.cs`; enforce `fiber.incidents.close` for retry, update `specs/002-fiber-incident-console/contracts/fiber-incidents.md`, return explicit ready/unavailable/failed outcomes, and keep the closed incident lifecycle/restoration state unchanged using `data-model.md` (`FiberIncident.closure_reason`, `IncidentArtifact.status`, `IncidentArtifact.source_revision`).
- [X] T055 [P] [US6] Build the unresolved-section confirmation/reason dialog, Incident History list, incident detail, KMZ download, and authorized retry control for unavailable/failed artifacts in `web/src/pages/fiber-incidents/CloseIncidentDialog.tsx`, `web/src/pages/fiber-incidents/IncidentHistoryTab.tsx`, and `web/src/pages/fiber-incidents/IncidentDetailDialog.tsx`; show the complete timeline, crew/contact snapshots, circuits, spans, closure reason, artifact state, and retry outcome.

### Verification

- [X] T056 [P] [US6] After T051/T053 create closure schema and behavior, add closure, migration, and KMZ tests in `qa/NocIfc.Application.Tests/FiberIncidentClosureTests.cs`, `qa/NocIfc.Application.Tests/SqliteFiberIncidentStoreTests.cs`, and `qa/NocIfc.Application.Tests/EntityFrameworkMigrationTests.cs` for complete/partial restoration, required confirmation/reason, history retention, the 20 MiB boundary, checksum, root `doc.kml`, valid XML/ZIP, unavailable geometry followed by fixture source recovery/retry, retry source revision, no partial artifact, and unchanged closed route/restoration state using `data-model.md` (`FiberIncident.closure_reason`, `FiberIncident.closed_at_utc`, `FiberIncident.closure_brief`, `IncidentRouteSnapshot.start_splice_id`, `IncidentRouteSnapshot.end_splice_id`, `IncidentRouteSnapshot.source_revision`, `IncidentSection.restoration_state`, `IncidentArtifact.status`, `IncidentArtifact.content_bytes`, `IncidentArtifact.byte_count`, `IncidentArtifact.sha256`, `IncidentArtifact.source_revision`).
- [X] T057 [P] [US6] Add API tests in `qa/NocIfc.Api.Tests/FiberIncidentsControllerTests.cs` for close permission, unresolved confirmation/reason validation, history access, KMZ download access, retry authorization via `fiber.incidents.close`, retry only for closed unavailable/failed artifacts, and the 503 fail-closed network-source result.
- [ ] T058 [US6] Run the US6 close/archive scenarios from `specs/002-fiber-incident-console/quickstart.md`; verify unavailable-at-closure KMZ becomes available after fake source recovery, the closed incident/restoration state is unchanged, and the downloaded KMZ passes `unzip -t` with root `doc.kml`.

**Checkpoint**: User Story 6 preserves a complete archive and unresolved work, and source/export failures never undo closure.

---

## Phase 9: Polish & Cross-Cutting Concerns

**Purpose**: Keep canonical documentation aligned and run the complete verification set after the selected stories are integrated.

- [X] T059 [P] Update `Documentation/API.md`, `Documentation/DATABASE_SCHEMA.md`, `Documentation/PERMISSIONS.md`, `Documentation/DATA_FLOWS.md`, `Documentation/FRONTEND.md`, and `Documentation/USER_GUIDE.md` for incident routes, additive schema, least-privilege actions, SQL Server read-only configuration/failure behavior, map flow, email review, closure, KMZ retry, and history.
- [X] T060 [P] Add/update source-reference pages at `Documentation/src/NocIfc.Api/Controllers/FiberIncidentsController.md`, `Documentation/src/NocIfc.Api/Controllers/ApplicationSettingsController.md`, and `Documentation/src/NocIfc.Application/Features/FiberIncidents/README.md` to match the implemented API, SQL Server setup/runtime boundary, persistence ownership, and operator-facing behavior.
- [ ] T061 Run `dotnet test NocIfc.sln`; run `npm run build` and `npm run lint` from `web/`; verify fresh and upgrade EF migrations with disposable SQLite data; run the timed/browser/fixture scenarios and the documented SC-003 operator usability exercise in `specs/002-fiber-incident-console/quickstart.md`; and run `git diff --check` without changing the baseline/adoption schema or local-only `tests/` files.
- [X] T062 [US6] Make successful detail mutations cancel stale reads, apply the returned snapshot immediately, and refetch the exact detail query; present Affected spans in a collapsible, 25-item paginated list.
- [X] T063 [US6] Start an asynchronous AI incident brief after a successful close, return the generation ID, expose the brief from Incident History, and summarize affected fiber as bounded route ranges/counts rather than a per-span inventory.
- [ ] T064 [US6] Run the focused browser scenarios in `quickstart.md` for route-add refresh, large affected-span pagination/collapse, close-triggered AI generation, failure retention, and reading the AI brief from history.

---

## Dependencies & Execution Order

### Phase Dependencies

- **Setup (Phase 1)**: No tasks; use the existing solution, projects, dependencies, and test harness.
- **Foundational (Phase 2)**: T001–T008 establish permissions, normalized network contracts, legacy GIS compatibility, storage, and fixtures before story work. T001/T002/T003 can start together; T004 follows T003; T005–T008 follow their referenced foundation items.
- **User Stories (Phase 3+)**: All stories require Phase 2. Implement in the listed P1 → P2 → P3 order when working sequentially; independent UI and QA files can be staffed in parallel. Shared-file work follows the explicit sequences below and does not prevent unrelated story files from progressing.
- **Polish (Phase 9)**: T059/T060 can run together after the relevant user-facing behavior stabilizes; T061 follows merged implementation and documentation.

### User Story Dependencies

```text
Phase 2
  ├── US1 (P1): incident creation and route snapshots
  │    ├── US2 (P1): active board and map summaries
  │    ├── US3 (P2): crews, additional routes, and restoration
  │    │    └── US6 (P3): closure and archive
  │    └── US4 (P2): affected-party email
  └── US5 (P2): SQL Server settings and table-column mapping (independent of incident records)
```

- **US1 (P1)**: Starts after Phase 2; no story dependency. Runtime provider mapping depends on the operator's inspected SQL schema; fixtures remain the test path until geometry/topology semantics are confirmed.
- **US2 (P1)**: Depends on US1 incident/span snapshots; can be tested using seeded incidents.
- **US3 (P2)**: Depends on US1's route/span and company/type configuration records; does not depend on US2.
- **US4 (P2)**: Functionally depends on US1 circuit snapshots and existing Fiber contacts; its shared store/controller tasks wait for the corresponding US3 shared-file work to finish.
- **US5 (P2)**: Depends on the additive SQL Server settings storage; can be implemented/tested independently of incident creation. Its UI is required before operators can configure source tables from the console.
- **US6 (P3)**: Functionally depends on US1 snapshots and US3 restoration state. Its shared store/controller/contract-file tasks wait for the US4 shared-file edits; independent UI and QA tasks may proceed once their contracts stabilize.

### Within Each User Story

- Complete domain/data and Application port/result contracts before their SQLite adapter work. Do not parallelize edits to `SqliteFiberIncidentStore.cs` or `FiberIncidentsController.cs`; finalize each story's shared contract first.
- Shared store/API order: T014 → T024 → T031 → T039 → T053 for `SqliteFiberIncidentStore.cs`, and T016 → T024 → T032 → T040 → T054 for `FiberIncidentsController.cs`; Application port additions precede adapters in T013 → T023 → T030 → T039 → T052 order.
- Shared EF model/migration order: T012 → T038 → T051 for `NocIfcDbContext.cs`, migration files, and `NocIfcDbContextModelSnapshot.cs`.
- Shared contract-file order: T045 → T054 for database-source and closure edits to `contracts/fiber-incidents.md`.
- Verification tasks do not impose test-first development; tests are required because persistence, authorization, external integration, lifecycle, and outbound email are constitution-governed risk areas.
- Do not connect this test environment to production SQL Server or assume source geometry/topology details; use deterministic fake providers and report the live integration prerequisite.
- Preserve existing `ConusMap` behavior outside Fiber Incident Console and reuse the existing Operational Email sender/history.

### Parallel Opportunities

- **Foundation**: T001/T002/T003; then T005/T006/T007/T008 after their own prerequisites. T006 covers legacy GIS storage compatibility; SQL read-only and settings flow tests cover the current database integration.
- **US1**: T009/T010/T011; after the models, T013/T015; T017/T018; then T019/T020/T021.
- **US2**: T025/T026 after the board contract; T027/T028 after implementation. T024 is serialized after US1 store/controller work and before US3's shared-file tasks.
- **US3**: T030 then T031 after T024; T032 after T031; T033/T034/T035 after API shapes stabilize.
- **US4**: T038 after T012/T037; T039 after T031/T032/T038; T040 after T039; T041/T042/T043 after the communication/API contract stabilizes.
- **US5**: T046/T047/T048 after the SQL Server settings contract is stable.
- **US6**: T050 and T051 can run in parallel once T038 is complete; T052 follows T039/T050; T053 follows T040/T051/T052; T054 follows T045/T053; then T055/T056/T057 follow the closure/API shape.
- **Polish**: T059/T060 touch separate documentation groups.

## Parallel Examples by User Story

### User Story 1

```text
T009 (incident/circuit records) || T010 (route/span/point records) || T011 (crew/timeline records)
After those models: T013 (create use case) || T015 (SQL Server network provider after schema inspection)
After the page contract: T017 (incident form) || T018 (roadless map)
After implementation: T019 (application/store tests) || T020 (SQL provider tests) || T021 (API tests)
```

### User Story 2

```text
T023 (Application query and store contract) → T024 (SQLite adapter and API)
After the active-board contract: T025 (summary/rotation UI) || T026 (map overlays/detail)
After implementation: T027 (query tests) || T028 (API tests)
```

### User Story 3

```text
After T024: T030 (response use cases and finalized port) → T031 (transactional persistence) → T032 (response API)
After the response API shape: T033 (management UI) || T034 (application tests) || T035 (API tests)
```

### User Story 4

```text
After T031/T032/T038: T039 (Application use case/port, then SQLite adapter) → T040 (API actions)
After the communication/API contract: T041 (email UI) || T042 (sender/application tests) || T043 (API tests)
```

### User Story 5

```text
After SQL Server settings API shape: T046 (Application Settings UI) || T047 (read-only connection/mapping tests) || T048 (controller authorization tests)
```

### User Story 6

```text
T050 (closure domain) || (after T038) T051 (artifact EF model/migration)
After T039/T050: T052 (closure use case/port) → (after T040/T051/T052) T053 (store) → T054 (API)
After closure/API contracts: T055 (history/close UI) || T056 (archive/KMZ tests) || T057 (API tests)
```

## Implementation Strategy

### MVP First (User Story 1)

1. Complete Phase 2 shared permissions, network-source port, and settings persistence.
2. Complete US1 incident creation, validated source snapshots, pending/unavailable handling, and roadless route display.
3. Validate US1 with deterministic network-source fixtures and browser checks before adding other workflows.
4. The SQL Server configuration UI is US5; complete setup and inspect the operator-provided schema before enabling runtime point/cable reads. The test environment must not connect to production.

### Incremental Delivery

1. Deliver US1 incident creation and route display as the first testable slice.
2. Add US2 active board totals, rotation, and overlays.
3. Add US3 crew coordination, connected damage, and restoration.
4. Add US4 reviewed affected-party email.
5. Add US5 operator-managed SQL Server connection/table-column configuration with write-only credentials and read-only access.
6. Add US6 closure brief, KMZ, and history.
7. Complete Phase 9 documentation, full tests/build/lint, migration checks, and browser validation.

### Parallel Team Strategy

1. Complete Phase 2 together because the permission catalog, network contracts, and settings storage are shared.
2. After US1 data contracts stabilize, separate contributors can implement independent UI and QA work. Serialize shared store/API tasks in US2 → US3 → US4 → US6 order and EF context/migration/snapshot work in US1 → US4 → US6 order; each story's Application port contract is finalized before its SQLite adapter.
3. Complete US6 after restoration behavior stabilizes, then integrate migrations, source docs, and full verification.

## Notes

- `[P]` tasks use different files and have no dependency on the parallel task.
- `[US#]` labels map directly to the six user stories in `spec.md`; US5 is SQL Server setup and US6 is close/history.
- `data-model.md` is canonical for every constrained persistence field; task citations name each exact `Entity.field` implemented.
- Do not use the local-only `tests/` directory or add production database rows, credentials, or live-provider responses to version control.
- Do not edit the EF Core baseline migration or `alembic_20261125_0025.schema`.
