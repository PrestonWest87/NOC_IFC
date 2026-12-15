---
description: "Implementation tasks for Fiber Incident Console"
---

# Tasks: Fiber Incident Console

**Input**: Design documents from `specs/002-fiber-incident-console/`

**Prerequisites**: [plan.md](plan.md), [spec.md](spec.md), [research.md](research.md), [data-model.md](data-model.md), [contracts/](contracts/)

**Verification**: Use the tracked xUnit projects under `qa/`, `dotnet test NocIfc.sln`, and frontend build/lint/browser checks. The separate `tests/` directory is local-only and MUST NOT be staged or re-added unless requested. Do not query either supplied GIS URL or send live email during fixture-based checks.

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

**Purpose**: Establish shared authorization, normalized GIS, and safe GIS-settings storage before story work.

**⚠️ CRITICAL**: All stories depend on these shared contracts. GIS settings storage is foundational because both the provider and the Application Settings editor use it; US5 completes the user-facing editor.

- [X] T001 [P] Add the `Fiber Incident Console` page and `Action: Create Fiber Incidents`, `Action: Manage Fiber Incidents`, `Action: Close Fiber Incidents`, and `Action: Send Fiber Incident Updates` keys to `contracts/permission_catalog.json`; keep them out of default analyst/custom-role grants in `src/NocIfc.Infrastructure/Persistence/EntityFramework/DatabaseSeeder.cs`.
- [X] T002 [P] Define the normalized read-only GIS port and route/layer DTOs in `src/NocIfc.Application/Abstractions/FiberIncidents/IFiberNetworkProvider.cs` and `src/NocIfc.Application/Abstractions/FiberIncidents/FiberNetworkModels.cs`, including stable feature IDs, ordered spans, endpoint IDs, RFC 7946 geometry, nullable measured meters, source revision, link identity, and distinct unavailable/invalid/disconnected/ambiguous/over-limit outcomes.
- [X] T003 [P] Add the GIS mapping and shared-credential properties plus a forward migration through `src/NocIfc.Infrastructure/Persistence/EntityFramework/Entities/SystemConfig.cs`, `src/NocIfc.Infrastructure/Persistence/EntityFramework/NocIfcDbContext.cs`, `src/NocIfc.Infrastructure/Persistence/EntityFramework/Migrations/`, and `src/NocIfc.Infrastructure/Persistence/EntityFramework/Migrations/NocIfcDbContextModelSnapshot.cs`; do not persist enabled/status fields. Cite `data-model.md` fields `SystemConfig.gis_links_json`, `SystemConfig.gis_credential_json`, `SystemConfig.updated_at_utc`, and `SystemConfig.updated_by`.
- [X] T004 Extend `src/NocIfc.Application/Abstractions/Settings/IOperationalIntegrationSettingsStore.cs`, `src/NocIfc.Application/Features/Settings/OperationalIntegrationSettingsCommands.cs`, and `src/NocIfc.Infrastructure/Persistence/Sqlite/SqliteOperationalIntegrationSettingsStore.cs` with atomic GIS-link reads/writes and a provider-only shared-login-credential read; validate the contract's `sourceWkid`/`fields` mapping JSON and URLs, keep credentials write-only in ordinary reads, retain omitted credentials, clear only on explicit null, and make settings reads/saves issue no GIS requests. Update interface fakes in `qa/NocIfc.Application.Tests/CloudStatusSyncClientTests.cs`, `qa/NocIfc.Application.Tests/AiopsTicketCommandsTests.cs`, `qa/NocIfc.Application.Tests/TieredAlertEscalationDeliveryTests.cs`, `qa/NocIfc.Application.Tests/RegionalHazardSyncClientTests.cs`, `qa/NocIfc.Application.Tests/CrimeDataSyncClientTests.cs`, and `qa/NocIfc.Application.Tests/ThreatHuntingCommandsTests.cs`. Use `data-model.md` fields `SystemConfig.gis_links_json`, `SystemConfig.gis_credential_json`, `SystemConfig.updated_at_utc`, and `SystemConfig.updated_by`.
- [X] T005 [P] Extend `qa/NocIfc.Application.Tests/EntityFrameworkMigrationTests.cs` to verify the additive GIS settings migration on fresh and existing compatible databases without editing the baseline migration or `alembic_20261125_0025.schema`.
- [X] T006 [P] Add GIS settings command/store tests in `qa/NocIfc.Application.Tests/GisLinkSettingsCommandsTests.cs` and `qa/NocIfc.Application.Tests/SqliteGisLinkSettingsStoreTests.cs` for malformed/duplicate links, required `sourceWkid`/field-role mappings, exact v1 endpoint host/path validation, rejection of userinfo/query/fragment/IP-literal URLs, atomic last-good preservation, omitted/cleared login-credential semantics, derived enabled state, safe ordinary reads, audit redaction, and no outbound requests on settings reads/saves; assert the `SystemConfig` field rules cited in T003/T004 and verify no status columns are persisted.
- [X] T007 [P] Extend `qa/NocIfc.Api.Tests/PermissionCatalogTests.cs` to verify the new page/actions are catalogued and the default analyst role receives no new incident grants.
- [X] T008 [P] Add reusable in-memory GIS fixtures in `qa/NocIfc.Application.Tests/FiberNetworkFixtures.cs` for both supplied layer mappings, synthetic subtype codes used only to verify configurable `pointKindValues`, source WKID 26915, 2,001-record pagination, connected/disconnected trace results, unavailable/authentication-failed responses, malformed geometry, and over-limit responses; exercise `sdm_Cable.meters=0/null` as unknown and validate `data-model.md` (`IncidentSection.gis_span_id`, `IncidentSection.geometry_geojson`, `IncidentSection.measured_length_m`, `IncidentRoutePoint.gis_feature_id`, `IncidentRoutePoint.geometry_geojson`).

**Checkpoint**: Shared permissions, GIS DTOs, safe settings persistence, and fixture data are ready. No user story may add another GIS contract or outbound-mail sender.

---

## Phase 3: User Story 1 - Open a fiber incident and locate its route (Priority: P1) 🎯 MVP

**Goal**: Create an active incident from the top-right dialog, preserve its starting details, and show its confirmed splice-to-splice fiber route in red without roadways.

**Independent Test**: With a connected two-span GIS fixture, an authorized user creates an incident and sees saved A/Z/splice/contact/circuit/initial-crew details and its red route. With GIS unavailable, creation succeeds in pending state without invented geometry; a source-confirmed invalid route is rejected while form values remain available for correction.

### Implementation

- [X] T009 [P] [US1] Add and validate `FiberIncident` and `IncidentCircuitSnapshot` domain records in `src/NocIfc.Domain/FiberIncidents/FiberIncident.cs` and `src/NocIfc.Domain/FiberIncidents/IncidentCircuitSnapshot.cs`; follow `data-model.md` fields `FiberIncident.id`, `FiberIncident.status`, `FiberIncident.started_at_utc`, `FiberIncident.a_location`, `FiberIncident.z_location`, `FiberIncident.start_splice_id`, `FiberIncident.end_splice_id`, `FiberIncident.on_site_contact_name`, `FiberIncident.on_site_contact_phone`, `FiberIncident.on_site_contact_email`, `FiberIncident.route_state`, `FiberIncident.route_retrieved_at_utc`, `FiberIncident.route_source_revision`, `FiberIncident.created_at_utc`, `FiberIncident.created_by`, `FiberIncident.updated_at_utc`, `FiberIncident.closed_at_utc`, `FiberIncident.closed_by`, `IncidentCircuitSnapshot.id`, `IncidentCircuitSnapshot.incident_id`, `IncidentCircuitSnapshot.source_directory_id`, `IncidentCircuitSnapshot.circuit_network_order_id`, `IncidentCircuitSnapshot.company`, `IncidentCircuitSnapshot.a_location`, `IncidentCircuitSnapshot.z_location`, and `IncidentCircuitSnapshot.display_order`.
- [X] T010 [P] [US1] Add route/span snapshot records in `src/NocIfc.Domain/FiberIncidents/IncidentSection.cs`, `src/NocIfc.Domain/FiberIncidents/IncidentRouteSnapshot.cs`, `src/NocIfc.Domain/FiberIncidents/IncidentRouteSpan.cs`, and `src/NocIfc.Domain/FiberIncidents/IncidentRoutePoint.cs`; follow `data-model.md` fields `IncidentSection.id`, `IncidentSection.incident_id`, `IncidentSection.gis_span_id`, `IncidentSection.name`, `IncidentSection.from_node_id`, `IncidentSection.to_node_id`, `IncidentSection.geometry_geojson`, `IncidentSection.measured_length_m`, `IncidentSection.restoration_state`, `IncidentSection.restored_at_utc`, `IncidentSection.restored_by`, `IncidentSection.source_revision`, `IncidentRouteSnapshot.id`, `IncidentRouteSnapshot.incident_id`, `IncidentRouteSnapshot.kind`, `IncidentRouteSnapshot.start_splice_id`, `IncidentRouteSnapshot.end_splice_id`, `IncidentRouteSnapshot.route_state`, `IncidentRouteSnapshot.retrieved_at_utc`, `IncidentRouteSnapshot.source_revision`, `IncidentRouteSnapshot.source_link_id`, `IncidentRouteSnapshot.source_link_name_snapshot`, `IncidentRouteSnapshot.total_measured_length_m`, `IncidentRouteSpan.route_snapshot_id`, `IncidentRouteSpan.incident_section_id`, `IncidentRouteSpan.sequence`, `IncidentRoutePoint.id`, `IncidentRoutePoint.route_snapshot_id`, `IncidentRoutePoint.incident_id`, `IncidentRoutePoint.gis_feature_id`, `IncidentRoutePoint.kind`, `IncidentRoutePoint.name`, `IncidentRoutePoint.on_span_id`, `IncidentRoutePoint.sequence`, `IncidentRoutePoint.geometry_geojson`, and `IncidentRoutePoint.source_revision`.
- [X] T011 [P] [US1] Add stable crew identity/assignment and creation-timeline domain records in `src/NocIfc.Domain/FiberIncidents/IncidentCrewIdentity.cs`, `src/NocIfc.Domain/FiberIncidents/IncidentCrewAssignment.cs`, and `src/NocIfc.Domain/FiberIncidents/IncidentTimelineEntry.cs`; follow `data-model.md` fields `IncidentCrewIdentity.id`, `IncidentCrewIdentity.crew_type`, `IncidentCrewIdentity.company_name`, `IncidentCrewIdentity.crew_name`, `IncidentCrewIdentity.lead_name`, `IncidentCrewIdentity.email`, `IncidentCrewIdentity.phone`, `IncidentCrewIdentity.created_at_utc`, `IncidentCrewIdentity.created_by`, `IncidentCrewIdentity.updated_at_utc`, `IncidentCrewAssignment.id`, `IncidentCrewAssignment.incident_id`, `IncidentCrewAssignment.crew_identity_id`, `IncidentCrewAssignment.crew_type`, `IncidentCrewAssignment.company_name`, `IncidentCrewAssignment.crew_name`, `IncidentCrewAssignment.lead_name`, `IncidentCrewAssignment.email`, `IncidentCrewAssignment.phone`, `IncidentCrewAssignment.dispatched_at_utc`, `IncidentCrewAssignment.on_site_at_utc`, `IncidentCrewAssignment.work_started_at_utc`, `IncidentCrewAssignment.work_completed_at_utc`, `IncidentCrewAssignment.created_at_utc`, `IncidentCrewAssignment.created_by`, `IncidentTimelineEntry.id`, `IncidentTimelineEntry.incident_id`, `IncidentTimelineEntry.event_type`, `IncidentTimelineEntry.body`, `IncidentTimelineEntry.event_at_utc`, `IncidentTimelineEntry.recorded_at_utc`, `IncidentTimelineEntry.actor_user_id`, `IncidentTimelineEntry.actor_display_name`, `IncidentTimelineEntry.crew_assignment_id`, `IncidentTimelineEntry.section_id`, `IncidentTimelineEntry.communication_id`, `IncidentTimelineEntry.route_snapshot_id`, `IncidentTimelineEntry.range_start_splice_id`, and `IncidentTimelineEntry.range_end_splice_id`.
- [X] T012 [US1] Add EF entities in `src/NocIfc.Infrastructure/Persistence/EntityFramework/Entities/FiberIncident.cs`, `src/NocIfc.Infrastructure/Persistence/EntityFramework/Entities/IncidentCircuitSnapshot.cs`, `src/NocIfc.Infrastructure/Persistence/EntityFramework/Entities/IncidentSection.cs`, `src/NocIfc.Infrastructure/Persistence/EntityFramework/Entities/IncidentRouteSnapshot.cs`, `src/NocIfc.Infrastructure/Persistence/EntityFramework/Entities/IncidentRouteSpan.cs`, `src/NocIfc.Infrastructure/Persistence/EntityFramework/Entities/IncidentRoutePoint.cs`, `src/NocIfc.Infrastructure/Persistence/EntityFramework/Entities/IncidentCrewIdentity.cs`, `src/NocIfc.Infrastructure/Persistence/EntityFramework/Entities/IncidentCrewAssignment.cs`, and `src/NocIfc.Infrastructure/Persistence/EntityFramework/Entities/IncidentTimelineEntry.cs`; register/configure them in `src/NocIfc.Infrastructure/Persistence/EntityFramework/NocIfcDbContext.cs`, add a forward migration under `src/NocIfc.Infrastructure/Persistence/EntityFramework/Migrations/`, and update `src/NocIfc.Infrastructure/Persistence/EntityFramework/Migrations/NocIfcDbContextModelSnapshot.cs` from the canonical `data-model.md` relationships, indexes, and delete behavior.
- [X] T013 [P] [US1] Add the incident persistence port and create/detail use cases in `src/NocIfc.Application/Abstractions/FiberIncidents/IFiberIncidentStore.cs` and `src/NocIfc.Application/Features/FiberIncidents/FiberIncidentCommands.cs`; snapshot GIS-provided start/end splice IDs, selected circuits, initial crews, and route provenance; save valid incidents as `PENDING` when auth/trace is unavailable or unverified; and reject source-confirmed invalid/disconnected/ambiguous routes without discarding entered values.
- [X] T014 [US1] After T012 creates the EF entities and T013 finalizes the create/detail port, implement atomic incident creation/detail persistence in `src/NocIfc.Infrastructure/Persistence/Sqlite/SqliteFiberIncidentStore.cs`, including route/span/point membership, circuit snapshots, initial crew assignments, creation timeline event, and non-sensitive global audit event in the same transaction; enforce unique `(incident_id, gis_span_id)` state from `data-model.md` (`IncidentSection.gis_span_id`, `IncidentSection.restoration_state`, `IncidentRouteSpan.route_snapshot_id`, `IncidentRouteSpan.incident_section_id`, `IncidentRouteSpan.sequence`).
- [ ] T015 [P] [US1] Implement and register the read-only ArcGIS FeatureServer provider in `src/NocIfc.Infrastructure/Integrations/FiberIncidents/HttpFiberNetworkProvider.cs` and `src/NocIfc.Api/Program.cs`; apply each link's `sourceWkid`/`fields` mapping, query up to 2,000 records per stable-OID page, transform WKID 26915 to WGS 84, use only authoritative GIS trace/relationship results for ordered spans, and map `sdm_Cable.meters` zero/null to unknown `IncidentSection.measured_length_m` as specified in `data-model.md`. Before each feature request enforce the exact v1 HTTPS host/path allowlist; reject userinfo, query/fragment components, IP-literal hosts, unapproved destinations, and all redirects/3xx without forwarding credentials or tokens. Resolve A/AAAA at connection time, pin only approved addresses, reject loopback/link-local/metadata/multicast/unspecified/other special-purpose addresses, and permit private ranges only when explicitly owner-approved. Keep token/trace destinations separately owner-approved and server-allowlisted; do not send credentials or make live calls until the GIS owner confirms auth and topology contracts. Enforce 10-second/20 MiB/5,000-feature aggregate bounds and maintain sanitized per-link process-local status with `NOT_VERIFIED` after API startup (no status database column). Use fake HTTP/token/DNS handlers only. Never invoke feature-layer create/update/delete or query either supplied URL.
- [X] T016 [US1] Add create/detail/reference/network-layer REST contracts in `src/NocIfc.Api/Contracts/FiberIncidentContracts.cs` and `src/NocIfc.Api/Controllers/FiberIncidentsController.cs` for the endpoints in `contracts/fiber-incidents.md`; enforce the page/create permissions and map validation, conflict, unavailable, and unauthorized results to documented HTTP responses.
- [X] T017 [P] [US1] Add the protected page route, Active Incidents/Incident History tab shell, and top-right Add Incident dialog in `web/src/utils/routeConfig.ts`, `web/src/pages/FiberIncidentPage.tsx`, and `web/src/pages/fiber-incidents/AddIncidentDialog.tsx`; capture start time, original A/Z/splice points, required on-site contact method, circuit references, and optional initial crew identities using the REST contract and `data-model.md` (`FiberIncident.started_at_utc`, `FiberIncident.a_location`, `FiberIncident.z_location`, `FiberIncident.start_splice_id`, `FiberIncident.end_splice_id`, `FiberIncident.on_site_contact_name`, `FiberIncident.on_site_contact_phone`, `FiberIncident.on_site_contact_email`).
- [X] T018 [P] [US1] Add the page-scoped roadless fiber map and page-local base-style control in `web/src/components/ConusMap.tsx` and `web/src/pages/fiber-incidents/FiberNetworkMap.tsx`, reusing the existing `MapContainer`; omit road layers only for this page, preserve existing caller defaults, keep incident colors independent of base style, convert/render normalized source geometry, and never draw an inferred path using `data-model.md` (`IncidentSection.geometry_geojson`, `IncidentSection.restoration_state`, `IncidentRoutePoint.kind`, `IncidentRoutePoint.geometry_geojson`).

### Verification

- [X] T019 [P] [US1] Add domain/use-case/SQLite/migration tests in `qa/NocIfc.Application.Tests/FiberIncidentCommandsTests.cs`, `qa/NocIfc.Application.Tests/SqliteFiberIncidentStoreTests.cs`, and `qa/NocIfc.Application.Tests/EntityFrameworkMigrationTests.cs` for valid creation, snapshots, pending GIS, invalid route rejection, and the canonical fields in `data-model.md` (`FiberIncident.started_at_utc`, `FiberIncident.start_splice_id`, `FiberIncident.end_splice_id`, `IncidentSection.gis_span_id`, `IncidentSection.geometry_geojson`, `IncidentSection.measured_length_m`, `IncidentRoutePoint.kind`).
- [ ] T020 [P] [US1] Add mocked-provider tests in `qa/NocIfc.Application.Tests/FiberNetworkProviderTests.cs` for point/cable source-field mapping, configurable subtype mapping with synthetic fixture codes only, 2,000-record page ordering, WKID conversion, `meters=0/null`, authoritative trace results, unconfirmed-token fail-closed behavior, read-only feature queries, exact v1 URL rejection cases, separately allowlisted token/trace targets, disabled redirects/3xx rejection, credential/token non-forwarding, connection-time DNS pinning, loopback/link-local/metadata/special-purpose address rejection, explicitly approved private ranges, and aggregate limits; use fake DNS/HTTP handlers and never send requests to either supplied GIS URL.
- [X] T021 [P] [US1] Add API contract/authorization tests in `qa/NocIfc.Api.Tests/FiberIncidentsControllerTests.cs` for authorized create/detail/reference reads, view-only create denial, invalid route rejection, pending-GIS success, and network-layer freshness/access outcomes.
- [ ] T022 [US1] Run the US1 create/map scenario from `specs/002-fiber-incident-console/quickstart.md` with the fake GIS provider and browser; verify the Active Incidents/Incident History tabs, top-right Add Incident dialog, saved incident, and red GIS-confirmed route within the 3-minute SC-001 target, and verify no request reached the supplied GIS endpoints.

**Checkpoint**: User Story 1 creates an incident, preserves pending state safely, and shows a confirmed route without roadways.

---

## Phase 4: User Story 2 - Monitor active incidents and affected fiber (Priority: P1)

**Goal**: Show cross-incident crew/fiber totals, a rotating incident summary, and selectable red/yellow/green active overlays with a five-second update outcome.

**Independent Test**: Seed multiple active incidents with dispatched crews, measured/unknown spans, restored sections, and an overlapping span; verify totals, rotation, map colors, selection, and updates visible to a second client within 5 seconds.

### Implementation

- [X] T023 [US2] After T014 creates the initial store, implement active-board aggregate/query rules in `src/NocIfc.Application/Features/FiberIncidents/FiberIncidentBoardQueries.cs` and `src/NocIfc.Application/Features/FiberIncidents/FiberIncidentBoardMetrics.cs`, and add the finalized active-board method/result DTO to `src/NocIfc.Application/Abstractions/FiberIncidents/IFiberIncidentStore.cs`; calculate age, dispatched/incomplete crew totals, unique active-span length, length-weighted restoration, and incomplete-measurement state using `data-model.md` (`FiberIncident.status`, `FiberIncident.started_at_utc`, `IncidentSection.gis_span_id`, `IncidentSection.geometry_geojson`, `IncidentSection.measured_length_m`, `IncidentSection.restoration_state`, `IncidentCrewAssignment.crew_type`, `IncidentCrewAssignment.dispatched_at_utc`, `IncidentCrewAssignment.work_completed_at_utc`); convert valid measured meters to display miles/kilometers and preserve unknown lengths as incomplete.
- [X] T024 [US2] After T014 creates the initial store, T016 defines the controller surface, and T023 finalizes the active-board Application port/result contract, implement its active-board query in `src/NocIfc.Infrastructure/Persistence/Sqlite/SqliteFiberIncidentStore.cs` and wire the compact `GET /active-board` through `src/NocIfc.Api/Contracts/FiberIncidentContracts.cs` and `src/NocIfc.Api/Controllers/FiberIncidentsController.cs`; return totals, incident summaries, GIS freshness, and per-incident span overlays without loading full history or KMZ bytes. This is the first shared store/controller extension; finish it before US3's shared-file edits.
- [X] T025 [P] [US2] Build the top summary with affected lengths in miles/kilometers, 10-second incident rotation, crew breakdown, restoration percentage, manual incident selection, and 3-second React Query polling in `web/src/pages/FiberIncidentPage.tsx`, `web/src/pages/fiber-incidents/FiberNetworkMap.tsx`, and `web/src/pages/fiber-incidents/fiberIncidents.ts`; render unknown lengths as incomplete instead of zero.
- [X] T026 [P] [US2] Add selectable incident/span overlays, status legend, overlap behavior, and incident breakdown opening in `web/src/pages/fiber-incidents/FiberNetworkMap.tsx` and `web/src/pages/fiber-incidents/IncidentDetailDialog.tsx`; show unrepaired red, partially restored yellow, and fully restored green while keeping overlapping incidents independently selectable from `data-model.md` (`IncidentSection.gis_span_id`, `IncidentSection.geometry_geojson`, `IncidentSection.restoration_state`).

### Verification

- [X] T027 [P] [US2] Add aggregate tests in `qa/NocIfc.Application.Tests/FiberIncidentBoardMetricsTests.cs` for crew counting, restored-span inclusion, unique-span deduplication, conflicting/unknown lengths, incident age, per-incident restoration, and incomplete-length reporting using `data-model.md` (`IncidentSection.gis_span_id`, `IncidentSection.measured_length_m`, `IncidentSection.restoration_state`, `IncidentCrewAssignment.crew_type`, `IncidentCrewAssignment.dispatched_at_utc`, `IncidentCrewAssignment.work_completed_at_utc`).
- [X] T028 [P] [US2] Add active-board API authorization/contract tests in `qa/NocIfc.Api.Tests/FiberIncidentsControllerTests.cs` for granted/denied access, summary totals, and incident-specific overlay status.
- [ ] T029 [US2] Run the US2 two-client board/map scenarios in `specs/002-fiber-incident-console/quickstart.md`; verify rotation and that an update made by one client is visible to the other within 5 seconds.

**Checkpoint**: User Story 2 reports accurate active totals and visible per-incident repair state independently of history and email.

---

## Phase 5: User Story 3 - Coordinate crews and record restoration (Priority: P2)

**Goal**: Select or create stable AECC/contractor crews, record milestones, add connected damage, restore any splice-to-splice range atomically, and retain a chronological timeline.

**Independent Test**: On a seeded active incident, add one crew of each type, enter ordered milestones, add connected damage, restore a range spanning multiple GIS spans, add a note, and verify timeline, length-weighted progress, and duplicate-assignment rejection.

### Implementation

- [X] T030 [US3] Implement crew selection/creation, milestone ordering, connected additional-route creation, splice-range restoration, and append-only timeline Application commands in `src/NocIfc.Application/Features/FiberIncidents/FiberIncidentResponseCommands.cs` and `src/NocIfc.Application/Features/FiberIncidents/FiberIncidentTimelineCommands.cs`; finalize all required `IFiberIncidentStore` methods and result DTOs in `src/NocIfc.Application/Abstractions/FiberIncidents/IFiberIncidentStore.cs` before adapter work. Enforce `data-model.md` fields `IncidentCrewIdentity.id`, `IncidentCrewIdentity.crew_type`, `IncidentCrewIdentity.company_name`, `IncidentCrewIdentity.crew_name`, `IncidentCrewIdentity.lead_name`, `IncidentCrewIdentity.email`, `IncidentCrewIdentity.phone`, `IncidentCrewAssignment.crew_identity_id`, `IncidentCrewAssignment.company_name`, `IncidentCrewAssignment.crew_name`, `IncidentCrewAssignment.lead_name`, `IncidentCrewAssignment.email`, `IncidentCrewAssignment.phone`, `IncidentCrewAssignment.dispatched_at_utc`, `IncidentCrewAssignment.on_site_at_utc`, `IncidentCrewAssignment.work_started_at_utc`, `IncidentCrewAssignment.work_completed_at_utc`, `IncidentRouteSnapshot.kind`, `IncidentRouteSnapshot.start_splice_id`, `IncidentRouteSnapshot.end_splice_id`, `IncidentRouteSnapshot.route_state`, `IncidentRouteSpan.sequence`, `IncidentSection.restoration_state`, `IncidentSection.measured_length_m`, `IncidentSection.restored_at_utc`, `IncidentSection.restored_by`, `IncidentTimelineEntry.event_type`, `IncidentTimelineEntry.body`, `IncidentTimelineEntry.event_at_utc`, `IncidentTimelineEntry.recorded_at_utc`, `IncidentTimelineEntry.actor_user_id`, `IncidentTimelineEntry.actor_display_name`, `IncidentTimelineEntry.range_start_splice_id`, and `IncidentTimelineEntry.range_end_splice_id`.
- [X] T031 [US3] After T024 completes the board store work and T030 finalizes the Application port/result contracts, add transactional crew-conflict, additional-route, range-restoration, and timeline persistence in `src/NocIfc.Infrastructure/Persistence/Sqlite/SqliteFiberIncidentResponseStore.cs`; require new GIS-confirmed topology to connect to the incident, preserve original endpoints, update every span in the selected range atomically, write its timeline and non-sensitive global audit events together, and prevent an active crew identity from being assigned to another incident using `data-model.md` (`IncidentCrewAssignment.crew_identity_id`, `IncidentCrewAssignment.work_completed_at_utc`, `IncidentRouteSnapshot.kind`, `IncidentRouteSpan.sequence`, `IncidentSection.restoration_state`, `IncidentTimelineEntry.route_snapshot_id`, `IncidentTimelineEntry.range_start_splice_id`, `IncidentTimelineEntry.range_end_splice_id`).
- [X] T032 [US3] After T031 completes the response store work, implement `GET/POST /crew-identities`, `POST /{incidentId}/crews` with `crewIdentityId`, `POST /{incidentId}/routes` with GIS-provided start/end splice IDs, restore-range, milestone, and timeline actions in `src/NocIfc.Api/Contracts/FiberIncidentContracts.cs` and `src/NocIfc.Api/Controllers/FiberIncidentsController.cs`; require `Action: Manage Fiber Incidents`, use only authoritative ordered trace/relationship results for added routes, preserve original A/Z endpoints, and return no partial writes on invalid ranges.
- [X] T033 [P] [US3] Build crew management, inline identity creation, milestone entry, affected-route editing, restore-range selection, and timeline UI in `web/src/pages/fiber-incidents/IncidentManagementPanel.tsx` and `web/src/pages/fiber-incidents/IncidentDetailDialog.tsx`; display server validation, Central-time milestones, restored lengths, and incomplete measurements.

### Verification

- [X] T034 [P] [US3] Add response-rule tests in `qa/NocIfc.Application.Tests/SqliteFiberIncidentStoreTests.cs` and `qa/NocIfc.Application.Tests/FiberIncidentCommandsTests.cs` for stable identity reuse, concurrent assignment rejection, milestone order, connected added routes, multi-span atomic restoration, invalid/disconnected/out-of-order endpoints without partial writes, length-weighted progress, unknown lengths, and append-only notes using `data-model.md` (`IncidentCrewAssignment.crew_identity_id`, `IncidentCrewAssignment.dispatched_at_utc`, `IncidentCrewAssignment.on_site_at_utc`, `IncidentCrewAssignment.work_started_at_utc`, `IncidentCrewAssignment.work_completed_at_utc`, `IncidentRouteSnapshot.start_splice_id`, `IncidentRouteSnapshot.end_splice_id`, `IncidentSection.restoration_state`, `IncidentSection.measured_length_m`, `IncidentTimelineEntry.body`, `IncidentTimelineEntry.range_start_splice_id`, `IncidentTimelineEntry.range_end_splice_id`).
- [X] T035 [P] [US3] Add manage-response authorization and validation tests in `qa/NocIfc.Api.Tests/FiberIncidentsControllerTests.cs` for denied roles, invalid child IDs, milestone ordering, disconnected additional routes, range endpoints, and note bounds.
- [ ] T036 [US3] Run the US3 crew/restoration/timeline scenarios from `specs/002-fiber-incident-console/quickstart.md`; verify multiple spans change together and event order displays correctly in `America/Chicago`.

**Checkpoint**: User Story 3 coordinates crews and records connected restoration without losing incident or timeline history.

---

## Phase 6: User Story 4 - Prepare and send affected-party updates (Priority: P2)

**Goal**: Generate an editable factual draft, suggest recipients from linked Network Orders/Circuits, review the complete message, and send through the existing Operational Email service.

**Independent Test**: Link circuits for two companies, review the generated draft and recipient groups, simulate partial delivery failure, and verify per-company results and a retryable draft.

### Implementation

- [X] T037 [P] [US4] Add `IncidentCommunication` and `IncidentCommunicationDelivery` domain records in `src/NocIfc.Domain/FiberIncidents/IncidentCommunication.cs` and `src/NocIfc.Domain/FiberIncidents/IncidentCommunicationDelivery.cs`; follow `data-model.md` fields `IncidentCommunication.id`, `IncidentCommunication.incident_id`, `IncidentCommunication.created_by`, `IncidentCommunication.created_at_utc`, `IncidentCommunication.updated_at_utc`, `IncidentCommunication.subject`, `IncidentCommunication.body`, `IncidentCommunication.recipient_snapshot_json`, `IncidentCommunication.state`, `IncidentCommunicationDelivery.id`, `IncidentCommunicationDelivery.communication_id`, `IncidentCommunicationDelivery.company`, `IncidentCommunicationDelivery.recipient_snapshot_json`, `IncidentCommunicationDelivery.operational_email_id`, `IncidentCommunicationDelivery.delivery_id`, `IncidentCommunicationDelivery.status`, `IncidentCommunicationDelivery.sent_at_utc`, and `IncidentCommunicationDelivery.failure_detail`.
- [X] T038 [US4] After T012 creates the initial EF model and T037 defines communication/domain records, map the communication/delivery entities in `src/NocIfc.Infrastructure/Persistence/EntityFramework/Entities/IncidentCommunication.cs` and `src/NocIfc.Infrastructure/Persistence/EntityFramework/Entities/IncidentCommunicationDelivery.cs`, register them in `src/NocIfc.Infrastructure/Persistence/EntityFramework/NocIfcDbContext.cs`, add a forward migration under `src/NocIfc.Infrastructure/Persistence/EntityFramework/Migrations/`, and update `src/NocIfc.Infrastructure/Persistence/EntityFramework/Migrations/NocIfcDbContextModelSnapshot.cs` from `data-model.md`.
- [X] T039 [US4] After T031/T032 complete the response store/controller work and T038 creates the communication schema, implement factual drafts, Fiber contact suggestions, editable recipient snapshots, company grouping, send outcomes, and retry history in `src/NocIfc.Application/Features/FiberIncidents/IncidentCommunicationCommands.cs`; first finalize the required `IFiberIncidentStore` methods/result DTOs in `src/NocIfc.Application/Abstractions/FiberIncidents/IFiberIncidentStore.cs`, then implement those methods in `src/NocIfc.Infrastructure/Persistence/Sqlite/SqliteFiberIncidentCommunicationStore.cs` in sequence. Persist the draft before sending through `src/NocIfc.Application/Features/OperationalEmail/OperationalEmailSendCommands.cs`, enforce the existing 200,000-character request bound without a new recipient-count cap, preserve company-scoped circuit details, write communication timeline/non-sensitive global audit outcomes, sanitize failure details, and retain `IncidentCircuitSnapshot.circuit_network_order_id`, `IncidentCircuitSnapshot.company`, `IncidentCircuitSnapshot.a_location`, `IncidentCircuitSnapshot.z_location`, `IncidentCommunication.recipient_snapshot_json`, `IncidentCommunication.state`, `IncidentCommunicationDelivery.status`, and `IncidentCommunicationDelivery.failure_detail` as defined in `data-model.md`.
- [X] T040 [US4] After T039 completes the communication store work, add contact/draft/edit/send REST actions in `src/NocIfc.Api/Contracts/FiberIncidentContracts.cs` and `src/NocIfc.Api/Controllers/FiberIncidentsController.cs`; require `Action: Send Fiber Incident Updates`, show reviewed recipients/content before sending, and do not require the broader Operational Email page grant.
- [X] T041 [P] [US4] Build the factual draft, recipient preview/edit, subject/body editor, send confirmation, grouped outcomes, and retry controls in `web/src/pages/fiber-incidents/IncidentEmailPanel.tsx`; keep sent snapshots immutable and show partial/failure outcomes.

### Verification

- [X] T042 [P] [US4] Add communication migration/application tests in `qa/NocIfc.Application.Tests/EntityFrameworkMigrationTests.cs` and `qa/NocIfc.Application.Tests/IncidentCommunicationCommandsTests.cs` using a fake sender for recipient suggestions, manual edits, company-only circuit details, uncapped recipient groups within the request bound, partial/failure delivery, and retry history; verify `data-model.md` fields `IncidentCommunication.subject`, `IncidentCommunication.body`, `IncidentCommunication.recipient_snapshot_json`, `IncidentCommunication.state`, `IncidentCommunicationDelivery.company`, `IncidentCommunicationDelivery.operational_email_id`, `IncidentCommunicationDelivery.delivery_id`, `IncidentCommunicationDelivery.status`, `IncidentCommunicationDelivery.sent_at_utc`, and `IncidentCommunicationDelivery.failure_detail`.
- [X] T043 [P] [US4] Add API tests in `qa/NocIfc.Api.Tests/FiberIncidentsControllerTests.cs` proving contacts/drafts/sends require the incident send action and do not require the Operational Email page grant.
- [ ] T044 [US4] Run the US4 preview, company-scope, partial-failure, retry, and under-two-minute workflow scenarios in `specs/002-fiber-incident-console/quickstart.md` with the test sender; do not send live email.

**Checkpoint**: User Story 4 sends reviewed updates through the existing sender and retains every grouped delivery result with its incident.

---

## Phase 7: User Story 5 - Configure GIS links (Priority: P2)

**Goal**: Let an authorized settings manager configure the supplied GIS endpoints with separate per-link schema JSON and one shared credential, while reads remain secret-safe and settings saves make no upstream requests.

**Independent Test**: Configure the two supplied links with different fixture schemas and one shared credential; verify each fixture maps independently, malformed updates preserve the last valid settings, the credential is not returned/logged, and edits require the existing application-settings action.

### Implementation

- [X] T045 [US5] Add `GET`/`PUT /api/v1/application-settings/gis-links` in `src/NocIfc.Api/Contracts/IntegrationSettingsContracts.cs`, `src/NocIfc.Api/Controllers/ApplicationSettingsController.cs`, and `specs/002-fiber-incident-console/contracts/fiber-incidents.md`; require the existing Settings & Admin page/Application Settings tab for reads and additionally enforce `Action: Manage Application Settings` for writes, return link/mapping data plus derived enablement, read-only process status, and a credential-configured flag but never the credential, retain omitted credentials, clear only on explicit null, and cite `data-model.md` fields `SystemConfig.gis_links_json`, `SystemConfig.gis_credential_json`, `SystemConfig.updated_at_utc`, and `SystemConfig.updated_by`. Do not add persisted status/toggle fields; keep `isEnabled` derived from configured links.
- [X] T046 [P] [US5] Add `web/src/pages/admin/GisLinksPanel.tsx` and integrate it into `web/src/pages/admin/ApplicationSection.tsx` under Settings → Application Settings; support the two supplied URLs with per-link `sourceWkid`/IFC-role-to-source-field mappings, one shared write-only login credential, automatically enabled valid links, read-only per-link status, and link-specific validation errors; provide no enable/disable toggle and do not probe endpoints.

### Verification

- [X] T047 [P] [US5] Extend `qa/NocIfc.Api.Tests/ApplicationSettingsContractsTests.cs` for mapping `sourceWkid`/role fields, configurable `pointKindValues` using synthetic codes (without production defaults), wrong JSON types, omitted-versus-null credential behavior, safe response serialization, and invalid link/schema values using the `SystemConfig` fields cited in T045.
- [X] T048 [P] [US5] Add `qa/NocIfc.Api.Tests/GisLinkSettingsControllerTests.cs` for page/tab reads, write-action denial, authorized writes, derived `isEnabled`, read-only process status, `NOT_VERIFIED` after restart or unconfirmed auth, credential redaction, audit/log safety, and no outbound request during read/save.
- [ ] T049 [US5] Run the US5 GIS-settings scenario from `specs/002-fiber-incident-console/quickstart.md` in the browser with two fake links and a fake shared credential; verify automatic enablement, read-only status, each fixture's mapping, invalid-config preservation, and that no request reaches the supplied URLs.

**Checkpoint**: User Story 5 configures both links independently through Application Settings and never exposes the shared secret.

---

## Phase 8: User Story 6 - Close and review an incident (Priority: P3)

**Goal**: Close with an explicit unresolved-work warning, retain a factual brief and KMZ when possible, and browse the complete record in Incident History.

**Independent Test**: Close one fully restored and one partially restored incident; verify both remain in history, active totals/overlays clear, unresolved spans/reason are preserved, available KMZ files contain valid root-level `doc.kml`, and an unavailable artifact can be retried after the fake GIS becomes available without changing closed incident/restoration state.

### Implementation

- [X] T050 [P] [US6] Add closure rules and the `IncidentArtifact` domain record in `src/NocIfc.Domain/FiberIncidents/FiberIncident.cs` and `src/NocIfc.Domain/FiberIncidents/IncidentArtifact.cs`; follow `data-model.md` fields `FiberIncident.closure_reason`, `FiberIncident.closure_brief`, `FiberIncident.closure_brief_generated_at_utc`, `FiberIncident.closed_at_utc`, `FiberIncident.closed_by`, `IncidentArtifact.id`, `IncidentArtifact.incident_id`, `IncidentArtifact.type`, `IncidentArtifact.status`, `IncidentArtifact.media_type`, `IncidentArtifact.filename`, `IncidentArtifact.content_bytes`, `IncidentArtifact.byte_count`, `IncidentArtifact.sha256`, `IncidentArtifact.generated_at_utc`, and `IncidentArtifact.source_revision`.
- [X] T051 [P] [US6] After T038 adds the communication schema, map `IncidentArtifact` in `src/NocIfc.Infrastructure/Persistence/EntityFramework/Entities/IncidentArtifact.cs`, register it in `src/NocIfc.Infrastructure/Persistence/EntityFramework/NocIfcDbContext.cs`, add a forward migration under `src/NocIfc.Infrastructure/Persistence/EntityFramework/Migrations/`, and update `src/NocIfc.Infrastructure/Persistence/EntityFramework/Migrations/NocIfcDbContextModelSnapshot.cs` using the canonical `data-model.md` artifact fields cited in T050. Keep shared context/migration/snapshot edits sequential; this task can run alongside T050 after T038 because the files are separate.
- [X] T052 [US6] After T039 finalizes the communication port additions and T050 defines the closure domain record, add closure/retry method-result DTOs to `src/NocIfc.Application/Abstractions/FiberIncidents/IFiberIncidentStore.cs` and implement explicit close confirmation, conditional closure reason, deterministic factual brief generation without an AI provider, KMZ creation from saved snapshots, and retry generation in `src/NocIfc.Application/Features/FiberIncidents/FiberIncidentClosureCommands.cs` and `src/NocIfc.Infrastructure/Integrations/FiberIncidents/IncidentKmzWriter.cs`. Retry uses saved geometry first; if it was unavailable at closure, query the currently verified GIS using stored route endpoints and the authoritative trace. Save only complete, bounded KMZ output with source revision/time; do not mutate closed route snapshots, restoration state, or lifecycle. Use .NET `XmlWriter`/`ZipArchive`, exclude contact/recipient data, and follow `data-model.md` (`FiberIncident.closure_reason`, `FiberIncident.closure_brief`, `FiberIncident.closed_at_utc`, `FiberIncident.closed_by`, `IncidentRouteSnapshot.start_splice_id`, `IncidentRouteSnapshot.end_splice_id`, `IncidentRouteSnapshot.route_state`, `IncidentRouteSnapshot.source_revision`, `IncidentSection.geometry_geojson`, `IncidentSection.measured_length_m`, `IncidentSection.restoration_state`, `IncidentArtifact.content_bytes`, `IncidentArtifact.byte_count`, `IncidentArtifact.sha256`, `IncidentArtifact.source_revision`, `IncidentTimelineEntry.event_type`).
- [X] T053 [US6] After T040 and T052 complete the communication controller and closure/retry Application contracts, add atomic close/history/artifact persistence and retry outcomes in `src/NocIfc.Infrastructure/Persistence/Sqlite/SqliteFiberIncidentClosureStore.cs`; retain unresolved work, the reason, timeline, communication results, and artifact state without rolling back closure when GIS/export fails, persist retry source revision/time and artifact bytes atomically, and never modify closed incident/restoration state during retry. Write closure/artifact timeline and non-sensitive global audit events transactionally using `data-model.md` (`FiberIncident.closure_reason`, `FiberIncident.closure_brief`, `FiberIncident.closed_at_utc`, `IncidentTimelineEntry.event_type`, `IncidentArtifact.status`, `IncidentArtifact.content_bytes`, `IncidentArtifact.source_revision`).
- [X] T054 [US6] After T045 updates the GIS-link settings contract and T053 completes closure persistence, add close/history/KMZ endpoints including `POST /{incidentId}/artifacts/kmz/retry` in `src/NocIfc.Api/Contracts/FiberIncidentContracts.cs` and `src/NocIfc.Api/Controllers/FiberIncidentsController.cs`; enforce `Action: Close Fiber Incidents` for retry, update `specs/002-fiber-incident-console/contracts/fiber-incidents.md`, return explicit ready/unavailable/failed outcomes, and keep the closed incident lifecycle/restoration state unchanged using `data-model.md` (`FiberIncident.closure_reason`, `IncidentArtifact.status`, `IncidentArtifact.source_revision`).
- [X] T055 [P] [US6] Build the unresolved-section confirmation/reason dialog, Incident History list, incident detail, KMZ download, and authorized retry control for unavailable/failed artifacts in `web/src/pages/fiber-incidents/CloseIncidentDialog.tsx`, `web/src/pages/fiber-incidents/IncidentHistoryTab.tsx`, and `web/src/pages/fiber-incidents/IncidentDetailDialog.tsx`; show the complete timeline, crew/contact snapshots, circuits, spans, closure reason, artifact state, and retry outcome.

### Verification

- [X] T056 [P] [US6] After T051/T053 create closure schema and behavior, add closure, migration, and KMZ tests in `qa/NocIfc.Application.Tests/FiberIncidentClosureTests.cs`, `qa/NocIfc.Application.Tests/SqliteFiberIncidentStoreTests.cs`, and `qa/NocIfc.Application.Tests/EntityFrameworkMigrationTests.cs` for complete/partial restoration, required confirmation/reason, history retention, the 20 MiB boundary, checksum, root `doc.kml`, valid XML/ZIP, unavailable geometry followed by fixture GIS recovery/retry, retry source revision, no partial artifact, and unchanged closed route/restoration state using `data-model.md` (`FiberIncident.closure_reason`, `FiberIncident.closed_at_utc`, `FiberIncident.closure_brief`, `IncidentRouteSnapshot.start_splice_id`, `IncidentRouteSnapshot.end_splice_id`, `IncidentRouteSnapshot.source_revision`, `IncidentSection.restoration_state`, `IncidentArtifact.status`, `IncidentArtifact.content_bytes`, `IncidentArtifact.byte_count`, `IncidentArtifact.sha256`, `IncidentArtifact.source_revision`).
- [X] T057 [P] [US6] Add API tests in `qa/NocIfc.Api.Tests/FiberIncidentsControllerTests.cs` for close permission, unresolved confirmation/reason validation, history access, KMZ download access, retry authorization via `Action: Close Fiber Incidents`, retry only for closed unavailable/failed artifacts, and the 503 fail-closed GIS result.
- [ ] T058 [US6] Run the US6 close/archive scenarios from `specs/002-fiber-incident-console/quickstart.md`; verify unavailable-at-closure KMZ becomes available after fake GIS recovery, the closed incident/restoration state is unchanged, and the downloaded KMZ passes `unzip -t` with root `doc.kml`.

**Checkpoint**: User Story 6 preserves a complete archive and unresolved work, and GIS/export failures never undo closure.

---

## Phase 9: Polish & Cross-Cutting Concerns

**Purpose**: Keep canonical documentation aligned and run the complete verification set after the selected stories are integrated.

- [X] T059 [P] Update `Documentation/API.md`, `Documentation/DATABASE_SCHEMA.md`, `Documentation/PERMISSIONS.md`, `Documentation/DATA_FLOWS.md`, `Documentation/FRONTEND.md`, and `Documentation/USER_GUIDE.md` for incident routes, additive schema, least-privilege actions, GIS configuration/failure behavior, read-only map flow, email review, closure, KMZ retry, and history.
- [X] T060 [P] Add/update source-reference pages at `Documentation/src/NocIfc.Api/Controllers/FiberIncidentsController.md`, `Documentation/src/NocIfc.Api/Controllers/ApplicationSettingsController.md`, and `Documentation/src/NocIfc.Application/Features/FiberIncidents/README.md` to match the implemented API, GIS provider/settings boundary, persistence ownership, and operator-facing behavior.
- [ ] T061 Run `dotnet test NocIfc.sln`; run `npm run build` and `npm run lint` from `web/`; verify fresh and upgrade EF migrations with disposable SQLite data; run the timed/browser/fixture scenarios and the documented SC-003 operator usability exercise in `specs/002-fiber-incident-console/quickstart.md`; and run `git diff --check` without changing the baseline/adoption schema or local-only `tests/` files.

---

## Dependencies & Execution Order

### Phase Dependencies

- **Setup (Phase 1)**: No tasks; use the existing solution, projects, dependencies, and test harness.
- **Foundational (Phase 2)**: T001–T008 establish permissions, GIS/settings contracts, storage, and fixtures before story work. T001/T002/T003 can start together; T004 follows T003; T005–T008 follow their referenced foundation items.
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
  └── US5 (P2): GIS settings editor (independent of incident records)
```

- **US1 (P1)**: Starts after Phase 2; no story dependency. Live provider mapping uses owner-supplied schemas/authentication; fixtures remain the implementation test path until approved nonproduction data is available.
- **US2 (P1)**: Depends on US1 incident/span snapshots; can be tested using seeded incidents.
- **US3 (P2)**: Depends on US1's route/span/crew identity records; does not depend on US2.
- **US4 (P2)**: Functionally depends on US1 circuit snapshots and existing Fiber contacts; its shared store/controller tasks wait for the corresponding US3 shared-file work to finish.
- **US5 (P2)**: Depends on Phase 2 GIS settings storage; can be implemented/tested independently of incident creation. Its UI is required before operators can configure links from the console.
- **US6 (P3)**: Functionally depends on US1 snapshots and US3 restoration state. Its shared store/controller/contract-file tasks wait for the US4 shared-file edits; independent UI and QA tasks may proceed once their contracts stabilize.

### Within Each User Story

- Complete domain/data and Application port/result contracts before their SQLite adapter work. Do not parallelize edits to `SqliteFiberIncidentStore.cs` or `FiberIncidentsController.cs`; finalize each story's shared contract first.
- Shared store/API order: T014 → T024 → T031 → T039 → T053 for `SqliteFiberIncidentStore.cs`, and T016 → T024 → T032 → T040 → T054 for `FiberIncidentsController.cs`; Application port additions precede adapters in T013 → T023 → T030 → T039 → T052 order.
- Shared EF model/migration order: T012 → T038 → T051 for `NocIfcDbContext.cs`, migration files, and `NocIfcDbContextModelSnapshot.cs`.
- Shared contract-file order: T045 → T054 for GIS-link and closure edits to `contracts/fiber-incidents.md`.
- Verification tasks do not impose test-first development; tests are required because persistence, authorization, external integration, lifecycle, and outbound email are constitution-governed risk areas.
- Do not query the supplied GIS URLs or assume schema/auth details; use deterministic fake providers and report the live integration prerequisite.
- Preserve existing `ConusMap` behavior outside Fiber Incident Console and reuse the existing Operational Email sender/history.

### Parallel Opportunities

- **Foundation**: T001/T002/T003; then T005/T006/T007/T008 after their own prerequisites. T006 tests exact endpoint syntax/allowlist validation; fake DNS, address-pinning, and redirect behavior is tested with T020.
- **US1**: T009/T010/T011; after the models, T013/T015; T017/T018; then T019/T020/T021.
- **US2**: T025/T026 after the board contract; T027/T028 after implementation. T024 is serialized after US1 store/controller work and before US3's shared-file tasks.
- **US3**: T030 then T031 after T024; T032 after T031; T033/T034/T035 after API shapes stabilize.
- **US4**: T038 after T012/T037; T039 after T031/T032/T038; T040 after T039; T041/T042/T043 after the communication/API contract stabilizes.
- **US5**: T046/T047/T048 after the GIS settings contract is stable.
- **US6**: T050 and T051 can run in parallel once T038 is complete; T052 follows T039/T050; T053 follows T040/T051/T052; T054 follows T045/T053; then T055/T056/T057 follow the closure/API shape.
- **Polish**: T059/T060 touch separate documentation groups.

## Parallel Examples by User Story

### User Story 1

```text
T009 (incident/circuit records) || T010 (route/span/point records) || T011 (crew/timeline records)
After those models: T013 (create use case) || T015 (GIS adapter)
After the page contract: T017 (incident form) || T018 (roadless map)
After implementation: T019 (application/store tests) || T020 (GIS tests) || T021 (API tests)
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
After GIS settings API shape: T046 (Application Settings UI) || T047 (contract tests) || T048 (controller authorization tests)
```

### User Story 6

```text
T050 (closure domain) || (after T038) T051 (artifact EF model/migration)
After T039/T050: T052 (closure use case/port) → (after T040/T051/T052) T053 (store) → T054 (API)
After closure/API contracts: T055 (history/close UI) || T056 (archive/KMZ tests) || T057 (API tests)
```

## Implementation Strategy

### MVP First (User Story 1)

1. Complete Phase 2 shared permissions, GIS port, and settings persistence.
2. Complete US1 incident creation, validated GIS snapshots, pending/unavailable handling, and roadless route display.
3. Validate US1 with deterministic GIS fixtures and browser checks before adding other workflows.
4. The live GIS configuration UI is US5; complete US5 and obtain owner-approved schemas/authentication before enabling operator-configured live links.

### Incremental Delivery

1. Deliver US1 incident creation and route display as the first testable slice.
2. Add US2 active board totals, rotation, and overlays.
3. Add US3 crew coordination, connected damage, and restoration.
4. Add US4 reviewed affected-party email.
5. Add US5 operator-managed GIS link/schema/shared-credential configuration.
6. Add US6 closure brief, KMZ, and history.
7. Complete Phase 9 documentation, full tests/build/lint, migration checks, and browser validation.

### Parallel Team Strategy

1. Complete Phase 2 together because the permission catalog, GIS contracts, and settings storage are shared.
2. After US1 data contracts stabilize, separate contributors can implement independent UI and QA work. Serialize shared store/API tasks in US2 → US3 → US4 → US6 order and EF context/migration/snapshot work in US1 → US4 → US6 order; each story's Application port contract is finalized before its SQLite adapter.
3. Complete US6 after restoration behavior stabilizes, then integrate migrations, source docs, and full verification.

## Notes

- `[P]` tasks use different files and have no dependency on the parallel task.
- `[US#]` labels map directly to the six user stories in `spec.md`; US5 is GIS settings and US6 is close/history.
- `data-model.md` is canonical for every constrained persistence field; task citations name each exact `Entity.field` implemented.
- Do not use the local-only `tests/` directory or add production GIS geometry, credentials, or live-provider responses to version control.
- Do not edit the EF Core baseline migration or `alembic_20261125_0025.schema`.
