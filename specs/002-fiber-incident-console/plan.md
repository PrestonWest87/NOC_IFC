# Implementation Plan: Fiber Incident Console

**Branch**: `002-fiber-incident-console` | **Date**: 2026-12-11 | **Spec**: [spec.md](spec.md)

**Input**: Feature specification from `specs/002-fiber-incident-console/spec.md`

## Summary

Add an incident-specific vertical slice to the current C# modular monolith and React/Vite SPA. It will save incident, crew, affected-span, timeline, communication, and closure state in SQLite; configure the supplied `sdm_SplicePoint`/`sdm_Cable` ArcGIS FeatureServer links with one shared login credential from Settings → Application Settings; use separate per-link source-to-IFC field mappings; display a roadless fiber layer and per-incident GeoJSON overlays using the existing MapLibre/Deck.gl stack; restore connected route ranges returned by the authoritative GIS trace/relationship; send reviewed updates through the existing Operational Email sender/history; and create a factual closure brief plus a KMZ from the saved GIS snapshot. If closure-time geometry is absent, an explicit authorized retry may query the currently verified GIS using stored route endpoints and save a separate KMZ snapshot with source revision/time, without changing closed incident or restoration state. Valid link configurations are enabled automatically with read-only per-link status and no toggle. US1 is a fixture-backed development slice; live operational use requires US5 plus GIS-owner confirmation of authentication and ordered-route details. No live request is made until those gates are satisfied. New schema changes are additive EF Core migrations. No new host, project, or frontend mapping dependency is required.

## Technical Context

**Language/Version**: .NET SDK 10.0.100 / C#; React 18.3.1; TypeScript 7.0.2; Vite 8.4.1.

**Primary Dependencies**: ASP.NET Core MVC, EF Core, SQLite, the existing Application Settings/secret-safe integration path, React Query 5.100.11, MapLibre GL 6.11.2, Deck.gl 9.4.0, and the existing Operational Email sender/history. KMZ uses .NET `XmlWriter` and `ZipArchive`; no new package is planned.

**Storage**: Shared SQLite database. Add incident-owned records through forward EF Core migrations and update the model snapshot; use the existing explicit SQLite store pattern for feature reads/writes. Extend `SystemConfig` additively with per-link mapping JSON and one separately stored shared login-credential payload. Settings reads return the mapping, derived enabled state, read-only sanitized per-link status, and a credential-configured flag, never secret contents. Link status is process-local operational state, not part of incident history or persisted schema, and resets to `NOT_VERIFIED` after API restart. Persist GIS route and reference-value snapshots so incident history survives upstream edits. Store bounded KMZ bytes with incident artifacts so existing full SQLite backup/restore covers them. Do not edit the Alembic baseline or its embedded schema.

**Testing**: `dotnet test NocIfc.sln` for Domain/Application/store/GIS/email/migration and API authorization/contract tests; `npm run build` and `npm run lint` from `web/`; browser/quickstart verification for map style, source-field mappings, automatic link enablement/read-only status, endpoint allowlist and DNS/redirect rejection, incident management, email draft review, KMZ retry after a fake GIS recovery, and history. Retry tests confirm that artifact generation records source revision/time without mutating closed incident/restoration state. Time the create-to-route and draft-to-delivery flows against SC-001/SC-004. Evaluate SC-003 using the operator usability protocol in `quickstart.md`; it is not an automated pre-merge gate. GIS tests use fixture FeatureServer responses with the supplied field names, fake token/DNS/HTTP handlers, and an authoritative ordered-route trace/relationship result; they never contact the supplied endpoints. The live adapter remains unavailable until its auth and topology contracts are confirmed. The web project has no existing unit-test script, so browser verification is required for end-to-end UI behavior.

**Target Platform**: Existing Linux Docker Compose deployment. Keep `dev`'s `noc-ifc-dev`/`./data-dev` isolated from `dev-c`'s `noc-ifc-dev-c`/`./data-dev-c`.

**Project Type**: Existing C# modular monolith with React/Vite SPA.

**Performance Goals**: Refresh the compact active-board snapshot every 3 seconds to meet the spec's 5-second user-visible update target. Load the base fiber layer once per source revision and request route details only for incident creation/selection; do not resend the full network layer on each poll. Honor the source's 2,000-record page limit with stable OID ordering/pagination, then bound aggregated GIS route and viewport-layer responses to 20 MiB and 5,000 features with a 10-second timeout. Convert source WKID 26915 geometry to 2D WGS 84 before publishing RFC 7946 GeoJSON. Reject incomplete page sets rather than displaying partial network data. Validate the aggregate caps against representative GIS data before enabling live links. Cap each stored KMZ at 20 MiB.

**Constraints**: V1 GIS feature targets are restricted to the two supplied HTTPS layer URLs on the exact host `gis.aecc.com`: FeatureServer layer 3 (`sdm_SplicePoint`) and layer 0 (`sdm_Cable`). Validate exact host/path; reject userinfo, query/fragment components, IP-literal hosts, and any unapproved URL. Disable automatic redirects and treat every 3xx as failure. The token authority and any trace destination are separate owner-approved targets and must be explicitly allowlisted before use; no credential/token is forwarded to redirects. The provided metadata reports WKID 26915, JSON/GeoJSON/PBF, pagination, and `maxRecordCount=2000`; actual feature values are queried only at runtime. `sdm_Cable.meters` is the authoritative length; zero/null means unknown, and `Mileage`, `Kilometers`, and `Shape__Length` are not substitutes. Each layer has its own field mapping and both use login credentials entered once in Application Settings. The expected auth is a credential-to-token exchange, but the token authority, request format, scope/binding, and expiry are unconfirmed; live GIS calls remain blocked until the GIS owner confirms the flow and provides approved nonproduction verification. The authoritative trace/relationship operation that returns ordered spans for GIS-provided start/end splice IDs is also unconfirmed; if it is unavailable, do not infer connectivity from coordinates. Use read-only feature queries; never invoke upstream create/update/delete. Settings reads/saves do not probe links; valid links are auto-enabled, status is read-only/process-local, and status resets to `NOT_VERIFIED` on API restart. Do not query either supplied URL from this environment. Keep production geometry and credentials out of version control and behind incident/settings permissions. The existing AIOps WebSocket is not reused. New incident page/actions are not granted automatically to existing custom roles or the default analyst role.

**Scale/Scope**: One NOC's configured fiber service area, active and closed incident records, and route-level span data. Active polling returns summaries and status overlays only; detailed history and KMZ are loaded on demand. GIS route results and viewport-scoped network-layer results are limited to 5,000 features/20 MiB; larger or incomplete results are reported as unavailable rather than partially rendered.

**GIS Egress Policy**: The fixed host allowlist is enforced when opening the connection, not only when saving settings. Resolve A/AAAA records and pin the connection to an address approved for `gis.aecc.com`; reject loopback, link-local, metadata, multicast, unspecified, and other special-purpose addresses. If the owner expects this host to resolve to a private range, require the exact approved range before enabling live access. Token/trace hosts must be separately owner-approved and allowlisted.

**GIS Auth Configuration**: The login credentials are user-managed in Application Settings, but the token authority and exchange flow are deployment-owned Infrastructure configuration, not user-editable GIS link URLs or JSON. The GIS owner must provide the exact token target and exchange contract before the provider may send credentials; approved token/trace destinations are added separately to the server-side allowlist.

## Constitution Check

*GATE: Must pass before Phase 0 research. Re-check after Phase 1 design.*

### Pre-research gate

| Principle | Result | Basis |
|---|---|---|
| I. Operational Integrity and Data Preservation | PASS | Additive schema only; snapshot GIS/reference values; closure and failed KMZ/email outcomes retain incident history; artifacts stay within the backed-up database. |
| II. Authorization at Every Server Boundary | PASS | Add a page grant and separate create/manage/close/send actions; GIS configuration uses the existing Application Settings action; feature routes enforce grants and normal settings reads never return credentials. |
| III. Bounded and Resilient Integrations | PASS | GIS pages and aggregate route/layer calls are bounded; auth and topology remain fail-closed owner gates; sanitized per-link status and route freshness are visible; invalid config preserves last-good state; closure and incident updates survive GIS or mail failures. |
| IV. Explicit Contracts and Compatibility | PASS | Add a shared permission contract, GIS normalization contract, API contract, and one forward EF migration; preserve Domain → Application → Infrastructure → host boundaries and the immutable baseline. |
| V. Verifiable Changes and Operational Observability | PASS | Plan includes migration, permission, failure-path, GeoJSON, KMZ, email-delivery, frontend-build, and browser checks; incident timeline and delivery outcomes provide operator evidence. |

**Gate note**: The GIS adapter boundary and normalized IFC contract are defined. The user supplied layer field metadata and selected `meters`, zero-as-unknown semantics. The exact credential-to-token flow and authoritative trace/relationship operation remain external rollout dependencies. Do not query the supplied endpoints; use fixtures until the GIS owner supplies approved nonproduction access and confirms both contracts.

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
└── pages/admin/GisLinksPanel.tsx
contracts/permission_catalog.json
qa/
├── NocIfc.Application.Tests/
└── NocIfc.Api.Tests/
```

**Structure Decision**: Keep incident rules and commands in the existing projects; introduce no new service or host. Use one Application-owned `IFiberIncidentStore`; each story's Application task owns its method/result-contract additions, followed by its SQLite adapter. Serialize shared incident store/controller work in US2 → US3 → US4 → US6 order, EF `NocIfcDbContext`/migration/model-snapshot edits in US1 → US4 → US6 order, and edits to `contracts/fiber-incidents.md` so GIS-link settings precede closure changes; parallelize UI and separate QA files only after each contract is stable. Extend the current Application Settings persistence/API and admin `ApplicationSection` with a GIS Links editor for a JSON link list and one shared write-only login credential. GIS GET requires the Settings & Admin page and Application Settings tab; PUT additionally requires `Action: Manage Application Settings`. Settings reads/writes never make outbound requests. V1 accepts only the two supplied HTTPS layer URLs for feature queries; token/trace destinations must be separately owner-approved and allowlisted. Disable automatic redirects. Keep vendor-specific ArcGIS field mapping, projection, trace/relationship, token exchange, paging, URL validation, and sanitized status in Infrastructure behind the normalized provider port. The API owns incident authorization and maps feature use cases to REST contracts. The frontend reuses `PageShell`, React Query, `MapContainer`, and Deck.gl; add a roadless map option and page-local base-style control while preserving existing `ConusMap` defaults for other pages. Runtime GIS geometry is served through the authorized integration path and is not committed as production data.

### Post-design gate

| Principle | Result | Design evidence |
|---|---|---|
| I. Operational Integrity and Data Preservation | PASS | `data-model.md` retains route/circuit snapshots, append-only timeline, delivery outcomes, closure brief, and KMZ state; additive migration preserves existing records. |
| II. Authorization at Every Server Boundary | PASS | `contracts/fiber-incidents.md` separates incident page/actions from the broad Operational Email page; GIS-link writes require `Action: Manage Application Settings`, and the shared credential is never returned. |
| III. Bounded and Resilient Integrations | PASS | ArcGIS pagination and aggregate route/layer calls are bounded and validated; only allowlisted destinations are queried after connection-time address validation, redirects are rejected, and links fail closed until auth/trace are confirmed; link failures are isolated and visible; invalid config preserves last-good state; KMZ is capped/retryable; email failures retain drafts/results. |
| IV. Explicit Contracts and Compatibility | PASS | API, GIS-link JSON, provider-normalization, `SystemConfig` EF schema, permission catalog, and frontend route have canonical contracts; changes use forward migrations and preserve the baseline. |
| V. Verifiable Changes and Operational Observability | PASS | `quickstart.md` defines migration, two-link fake GIS mapping, shared-credential redaction, invalid-config preservation, authorization, route-state, email-failure, KMZ retry after GIS recovery, build, browser validation, and the separate SC-003 operator usability protocol. |

**Post-design gate note**: No constitution violations or additional-project/dependency exceptions are required. The per-link source-field mappings and `sdm_Cable.meters` rule are in the spec/model/contract. The two feature-layer URLs are the v1 request allowlist; the token exchange and authoritative ordered-route operation remain GIS-owner rollout gates. The GIS link editor remains usable with fixture data while live calls are `NOT_VERIFIED`. The plan does not assume live access.

## Delivery Sequencing

- **Fixture-backed US1**: Complete shared foundations and US1, then validate creation, pending state, and route rendering against the fake GIS provider. This is a testable development slice, not a live operational release.
- **Live GIS readiness**: US5 provides the operator settings UI/API; live routes remain disabled until the GIS owner confirms the token exchange, authoritative ordered-route response, and approved DNS destinations.
- **Shared store/API ownership**: Application owns one `IFiberIncidentStore`. Finalize each story's Application port methods/result DTOs before its SQLite adapter. Serialize the shared store/controller work in US2 → US3 → US4 → US6 order; serialize EF context/migration/model-snapshot work in US1 → US4 → US6 order, and update the GIS-link and closure sections of `contracts/fiber-incidents.md` sequentially. Parallelize only independent UI or QA files after each contract is stable.

## Complexity Tracking

No constitution violations. No additional project, host, or third-party dependency is proposed.
