# Research: Fiber Incident Console

## Findings

- The user has replaced the ArcGIS REST source with a direct SQL Server connection. Server name, IP, named instance, optional port/catalog, SQL username/password, and source tables are configured in Application Settings. The database/catalog and actual table schema have not yet been provided.
- The SQL login will be configured read-only by the operator. IFC setup has only `SELECT 1` connection testing and parameterized `INFORMATION_SCHEMA.COLUMNS` discovery; no source rows or credentials are returned by discovery, and the application exposes no source write operation.
- The point/cable table geometry types, source WKID, point-kind codes, measured-length column, and cable from/to topology fields are unknown until the operator configures a test/production connection and reviews the metadata. Do not infer route connectivity or geometry from column names or coordinate proximity.
- This checkout is a test environment and must not connect to production. Use fake SQL clients for local tests; production connection and integration checks are performed later by the operator in the intended environment.
- The active backend is a C# modular monolith with Domain, Application, Infrastructure, API, Worker, Webhook, and Migrator projects. EF Core owns schema changes; existing feature stores use explicit SQLite adapters. The React map stack already includes MapLibre and Deck.gl.
- `ConusMap` explicitly adds two Arkansas roadway layers, so the incident console needs a roadless map variant scoped to this page. Shared maps must keep their current defaults.
- Resource Allocation polls every 30 seconds; the AIOps board polls every 10 seconds. Neither meets the feature's five-second cross-user update target. The AIOps WebSocket is restricted to AIOps permissions and should not become an incident event channel.
- Existing Network Order/Circuit and Fiber contact directories are available through settings use cases. Operational Email already persists message and delivery snapshots and uses the configured sender; its current Fiber Outage follow-ups require a sent outage source and some company-routed previews are read-only.

## Decisions

### 1. Keep the feature inside the existing C# modular monolith

**Decision**: Add incident-specific Domain records and rules, Application commands/queries and narrow ports, Infrastructure SQL metadata/SQLite adapters, a feature-scoped API controller, and a React page. Use EF Core for forward schema migrations and the model snapshot; use the existing explicit SQLite-store pattern for incident transactions. Do not add a new host or project.

**Rationale**: This follows the documented dependency direction and keeps the feature compatible with the existing API, shared SQLite database, Migrator, permission catalog, and React SPA.

**Alternatives considered**:

- A separate incident service or project: rejected because the API and data are already shared by the existing modular monolith and no independent deployment requirement was requested.
- Reusing Resource Allocation personnel, equipment, or site status as incident state: rejected because those records describe allocation/readiness, not incident-specific staffing groups, dispatch milestones, restored spans, or closed history.

### 2. Superseded ArcGIS REST research

**Status**: This original design was superseded on 2026-12-16 when the user selected direct SQL Server access. Do not implement the ArcGIS REST adapter or token flow described below; the legacy GIS settings columns/routes remain only for compatibility.

**Decision**: Implement a read-only ArcGIS REST provider behind the existing Application port for the supplied `sdm_SplicePoint` (layer 3) and `sdm_Cable` (layer 0) FeatureServer links. Each valid link has its own source-to-IFC field-mapping JSON and becomes enabled automatically; users cannot separately toggle it. Use layer Query for features, request RFC 7946 GeoJSON with `outSR=4326` (or reproject from source WKID 26915), and page through at most 2,000 source records per request using stable OID ordering and `resultOffset`. The application aggregates no more than 5,000 features/20 MiB per route or viewport response and uses a 10-second timeout. The normalized route contains ordered stable span IDs, endpoint IDs, source geometry, and nullable source-measured meters. For `sdm_Cable`, map `meters`; zero/null means unknown. Keep source-field mapping, projection, token exchange, response bounds, and sanitized link errors inside Infrastructure.

**Rationale**: The supplied metadata establishes the layer names, source fields, coordinate reference, query formats, pagination support, and source length field, while per-link JSON lets settings managers map source field names to the normalized IFC contract without hardcoding layer-specific aliases in the UI. The returned feature values are runtime data and need not be known in planning. GIS supplies selected start/end splice points; an authoritative trace/relationship response must return ordered spans and endpoint IDs. Stable IDs and source ordering prevent choosing a route from coordinate proximity. Source `meters` preserves the GIS-measured length; the map's shape length is not used to invent cable length.

**Failure behavior**: Distinguish per-link `NOT_VERIFIED`, `AVAILABLE`, `UNAVAILABLE`, `AUTHENTICATION_FAILED`, `INVALID_CONFIGURATION`, `UNSUPPORTED_QUERY`, and `OVER_LIMIT`; route freshness remains available from each route snapshot's retrieval/source-revision metadata. A valid saved link is enabled automatically; per-link status is read-only, process-local, and starts `NOT_VERIFIED` after API restart. Settings reads/saves do not probe links. Until the owner confirms the token exchange, live requests remain blocked. An unavailable source leaves a saved incident pending and retains the last valid snapshot; invalid, disconnected, or ambiguous routes are not drawn as confirmed paths. Honor the service's 2,000-record page limit; stop and report incomplete results if the 10-second, 20 MiB, or 5,000-feature aggregate cap is exceeded rather than saving/rendering partial geometry.

**Alternatives considered**:

- Vendor-native GIS JSON or SDK in the UI: rejected because no provider is identified and it would expose vendor fields, credentials, and coordinate conventions to the browser.
- OGC API Features: suitable if the selected GIS offers it, but a feature query does not by itself guarantee the ordered connected route required by the incident flow.
- OGC API Routes: not selected because the currently published route profile is a draft and still requires fiber-specific topology and length semantics.
- Connecting only the splice-point coordinates with a straight line: rejected because it invents a route and can misrepresent affected customers and distance.

**Topology dependency**: The supplied cable layer fields do not list explicit from/to splice IDs, and the layer metadata does not establish a trace service or cable-to-splice relationship. ArcGIS relationship metadata and Query Related Records can return related features, while Utility/Trace Network trace operations may be hosted separately; neither capability is confirmed for these links. The IFC provider consumes an owner-confirmed trace/relationship result; if that capability is unavailable, the route remains pending/unavailable rather than being inferred from proximity.

### 3. Keep the fiber network layer separate from road and incident layers

**Decision**: Reuse `MapContainer`, `ConusMap`, MapLibre, and Deck.gl. Add a roadless option that omits only `ConusMap`'s explicit primary/secondary road layers; retain existing behavior for every current caller. Add a page-local base-style control, separate from incident-state colors. Once SQL table geometry and WKID are inspected, convert viewport bounds to the source spatial reference and publish normalized WGS 84 GeoJSON. Render the fiber-only base network as a region/viewport-scoped layer; render incident spans as separate pickable overlays with status color and per-incident identity. Keep the 10-second/20 MiB/5,000-feature aggregate bounds; narrow the viewport or report unavailable rather than rendering a partial network.

**Rationale**: The existing map has local MapLibre/Deck.gl rendering and versioned `/maps/` assets, but no fiber topology. Separating the base layer and incident overlays lets operators adjust the base appearance without changing incident status colors. Production network topology must not be committed to the repository; database-derived source data must remain access-controlled.

**Alternatives considered**:

- Removing road layers globally: rejected because Resource Allocation, AIOps, Regional Grid, Facilities, and Threat Telemetry share `ConusMap` and currently rely on its defaults.
- Drawing span paths with the existing short `LineLayer` site spokes: rejected because it does not represent multi-span GIS topology.
- Adding another map library: rejected because current dependencies already render GeoJSON paths and points.

### 4. Poll one bounded active-board snapshot every three seconds

**Decision**: Use one compact active-board query polled by React Query every three seconds, including the totals, incident summaries, and active span status needed for the board. Load base network geometry once per version and incident route snapshots on demand; mutations immediately invalidate the local query. History details and KMZ files load only when selected/downloaded.

**Rationale**: Three-second polling meets the spec's five-second visibility outcome with the smallest extension of existing frontend patterns. It updates changes made by other operators; local mutation invalidation alone does not. A new WebSocket would add a general incident broadcast surface while the existing WebSocket is intentionally AIOps-scoped.

**Alternatives considered**:

- Reuse Resource Allocation's 30-second polling or AIOps' 10-second polling: rejected because they miss the stated update target.
- Add a new WebSocket/event bus: deferred because a single compact poll is sufficient for the stated NOC workflow and avoids broadening the existing AIOps connection contract.

### 5. Keep incident history independent of mutable reference directories

**Decision**: Store each incident's selected Network Order/Circuit details and GIS span geometry/name/length as incident snapshots. Keep span repair state, crew milestones, text notes, and communication results incident-scoped. A restoration action names any two splice points on the incident route and updates all constituent span rows in that connected range together. Do not cascade-delete an incident when GIS or reference-directory entries change.

**Rationale**: Administrators can replace the existing reference directories; closed incident history must remain complete after those records change. A separate repair state per incident is required even if two incidents reference the same physical GIS span.

**Alternatives considered**:

- Depend on live Network Orders/GIS rows for historical display: rejected because reference edits and GIS updates would rewrite the meaning of the archived incident.
- Reuse the global AIOps timeline as the sole incident history: rejected because it does not own fiber spans, company communications, restoration state, or incident lifecycle.

### 6. Reuse Operational Email's sender and delivery history, not its Fiber Outage follow-up source

**Decision**: Add an incident-scoped draft/send use case that uses the existing Operational Email send/history/sender path and links all resulting message/delivery IDs to the incident. Keep the incident page's own send action; do not require the broader Operational Email page grant. Partition circuit-bearing deliveries by company and reuse the existing circuit-scoped disclosure rules. Save the editable incident draft and recipient snapshot before attempting delivery.

**Rationale**: The existing high-level Operational Email path records sender, recipients, message content, timestamps, and delivery outcomes. The low-level sender alone would require duplicating this history. Existing Fiber Outage Update is not suitable as a source because it requires a successfully sent outage, and its company-specific preview is not editable as required by the incident workflow.

**Alternatives considered**:

- Add a second SMTP client/provider: rejected because the current sender is already shared and centrally configured.
- Reuse Fiber Outage Update as-is: rejected because an incident may not have an Operational Email Fiber Outage source and the current source workflow does not meet the editable incident-draft requirement.
- Send to all companies in one circuit-bearing message: rejected because it can expose one company's circuit details to another company's recipients.

### 7. Generate the closure brief and KMZ from saved incident snapshots

**Decision**: Generate a factual text brief from saved incident fields and timeline entries, without depending on an AI provider. At closure, use saved source snapshots to write a KML 2.2-compatible subset and package a root-level `doc.kml` as KMZ. Use .NET `XmlWriter` and `ZipArchive`; store the artifact with incident history as a SQLite BLOB with a 20 MiB cap, matching the existing combined Operational Email attachment bound so the existing full SQLite backup includes it. If geometry was unavailable at closure, an explicit authorized retry may query the currently verified SQL source using the stored route endpoints and validated topology, then save a new KMZ snapshot with the returned source revision and generation time. The retry never changes the closed incident's route snapshots, span restoration state, or lifecycle. If source data or generation remains unavailable or the cap is exceeded, retain an unavailable/failed state and allow another retry without blocking closure.

**Rationale**: A factual template is deterministic and remains available during AI outages. A saved snapshot gives the artifact a clear relationship to the route known for the incident. Built-in .NET APIs avoid a new KML dependency, and database storage preserves the artifact across full backup/restore.

**Alternatives considered**:

- Generate the archive from a fresh source query at download time: rejected because it could change archived geometry after closure or fail later.
- Store production KMZ files outside the SQLite backup: rejected because a successful database restore could then lose history artifacts.
- Add a third-party KML library: rejected because the required KML subset is small and the standard library can safely escape XML and package the file.

### 8. Add incident-specific grants and auditable, least-privilege actions

**Decision**: Add a page grant plus separate create, manage-response, close, and send-update actions in `contracts/permission_catalog.json`. Enforce them on every feature route. Do not grant the new page/actions to existing custom roles or the default analyst role automatically; administrators assign the required grants. Record actor/time and event type in the incident timeline and global audit without copying contact details, recipient lists, or message bodies into global audit details.

**Rationale**: Fiber topology, on-site contacts, and external emails are sensitive operational data. Existing UI visibility is not an authorization boundary; the permission catalog is enforced by the API.

**Alternatives considered**:

- Requiring the broad Operational Email page grant for incident sends: rejected because users need a narrow incident-specific send capability.
- Giving all Resource Allocation users incident mutation rights: rejected because staffing/allocation and damage/closure/email authority are different responsibilities.

### 9. Configure a read-only SQL Server source in Application Settings

**Decision**: Add a Fiber Network Database panel under Settings → Application Settings. Reads require the existing Settings & Admin page and Application Settings tab; connection changes, tests, column discovery, and table-mapping writes additionally require `Action: Manage Application Settings`. Extend `SystemConfig` with SQL Server connection JSON, a separate write-only password, and point/cable table-mapping JSON through an additive EF migration. The UI accepts server name, explicit IP, named instance or optional TCP port, optional catalog, username, and password. Table/schema names are entered manually; the column-discovery action returns only names/types/nullability from SQL Server metadata. Do not return or log passwords or connection strings.

**Rationale**: SQL Server is now the chosen network-data source. Manual schema/table entry avoids enumerating unrelated objects; metadata discovery lets the operator map the actual schema before runtime reads are enabled. The source database remains separate from the application's SQLite database.

**Alternatives considered**:

- General connection-string or SQL-text input: rejected because the server must control connection security and SQL operations.
- Returning the password in settings reads: rejected; the panel exposes only a configured flag and uses the existing write-only SystemConfig secret pattern.
- Continuing to use GIS REST settings: superseded by the user's decision to connect directly to SQL Server. Legacy GIS columns/endpoints are retained only for compatibility and are not used by the current UI/runtime source.

### 10. Keep external SQL operations read-only

**Decision**: Use `Microsoft.Data.SqlClient` with SQL Authentication, `Encrypt=Mandatory`, certificate validation, `HostNameInCertificate`, and `ApplicationIntent=ReadOnly`. Test connection with `SELECT 1`; discover columns with a parameterized `SELECT TOP (501)` from `INFORMATION_SCHEMA.COLUMNS`. Do not expose a SQL editor, generic query endpoint, insert/update/delete command, or DDL path. The operator-provisioned SQL login must have only the SELECT and metadata-visibility permissions required by IFC.

**Rationale**: `ApplicationIntent=ReadOnly` is a routing hint, not a permission boundary. The read-only account is the source-side enforcement, while the application's typed client contains only fixed SELECT operations and parameterized table metadata reads. Connection strings and passwords are never logged or returned.

**Alternatives considered**:

- Trusting only `ApplicationIntent=ReadOnly`: rejected because SQL Server does not enforce statement read-only from that flag alone.
- Interpolating table/schema names into a generic query: rejected; metadata requests parameterize identifiers, and future data reads must validate/quote mapped identifiers and select only configured columns.

### 11. Defer runtime geometry and route traversal until schema inspection

**Decision** (superseded: `SqlServerFiberNetworkProvider` now serves layers and routes from the saved mappings): Keep `UnverifiedFiberNetworkProvider` fail-closed while the operator configures the test/production connection and inspects actual table metadata. The Settings UI collects point geometry or coordinate columns, cable geometry, measured length, from/to node IDs, point-kind codes, and optional fields. Runtime ICM map/route queries are enabled only after the actual source geometry format, WKID, and endpoint topology semantics are confirmed. The test environment must not connect to production.

**Rationale**: Column names alone do not prove geometry representation, spatial reference, or graph connectivity. A route must be an ordered connected path; coordinate proximity must never fabricate topology. The metadata flow can be completed using mocked SQL results before the operator configures the intended read-only database login.

**Alternatives considered**:

- Infer geometry or cable connectivity from column names: rejected because labels do not establish geometry serialization, SRID, or endpoint semantics.
- Connect the test environment to production to discover columns: rejected; the user identifies production as the primary integration-test environment.

### 12. Serialize changes to the shared incident persistence port

**Decision**: Keep one Application-owned `IFiberIncidentStore`. Each story's Application work defines its port methods and result DTOs before the Infrastructure SQLite adapter implements them. Serialize shared store/controller work in board → response → communication → closure order and EF context/migration/model-snapshot work in initial incident → communication → closure order; parallel work is limited to separate UI and QA files after each contract is stable.

**Rationale**: Existing Application features use narrow Application-owned stores implemented by explicit SQLite adapters, and a single feature store avoids duplicating transaction and audit behavior. The same concrete files serve multiple stories, so parallel store/controller edits would conflict.

**Alternatives considered**:

- Give each story a separate SQLite store: rejected because incident mutations share snapshots, timeline/audit transactions, and active crew/span invariants.
- Edit Application port signatures and SQLite implementations concurrently: rejected because the adapter must implement the finalized port contract.

## External implementation dependency

The SQL Server product is known, but the database/catalog name, tables, column types, geometry format/SRID, and cable endpoint relationships are pending schema inspection. Do not connect this test environment to production or request credentials in chat. Use mocked metadata/connection results for development; the operator will enter the read-only SQL login in the intended environment. Keep runtime ICM map/route access disabled until the actual schema is reviewed.

## References

- Project boundaries and migration ownership: [`Documentation/ARCHITECTURE.md`](../../Documentation/ARCHITECTURE.md), [`Documentation/MIGRATION_COMPATIBILITY.md`](../../Documentation/MIGRATION_COMPATIBILITY.md), and [`AGENTS.md`](../../AGENTS.md).
- Existing map implementation: `web/src/components/ConusMap.tsx`, `web/src/components/MapContainer.tsx`, `web/src/pages/resources/BoardTab.tsx`, and `web/src/pages/regional-grid/GeospatialTab.tsx`.
- Existing email, directory, permission, and persistence patterns: `src/NocIfc.Application/Features/OperationalEmail/`, `src/NocIfc.Application/Features/Settings/SettingsReferenceDirectoryCommands.cs`, `src/NocIfc.Api/Authorization/PermissionFilters.cs`, and `src/NocIfc.Infrastructure/Persistence/Sqlite/SqliteResourceStore.cs`.
- Existing Operational Email bounds and retention behavior: [`Documentation/API.md`](../../Documentation/API.md) and `src/NocIfc.Application/Features/OperationalEmail/`.
- [SQL Server connection strings](https://learn.microsoft.com/en-us/sql/connect/ado-net/connection-strings?view=sql-server-ver17), including named-instance discovery and certificate name validation.
- [SQL Server Browser](https://learn.microsoft.com/en-us/sql/database-engine/configure-windows/sql-server-browser-service-database-engine-and-ssas?view=sql-server-ver17), including the UDP 1434 requirement for named instances.
- [`INFORMATION_SCHEMA.COLUMNS`](https://learn.microsoft.com/en-us/sql/relational-databases/system-information-schema-views/columns-transact-sql?view=sql-server-ver17) for read-only schema discovery.
- [Microsoft.Data.SqlClient read-intent and TLS settings](https://learn.microsoft.com/en-us/sql/connect/ado-net/connection-options?view=sql-server-ver17).
- [RFC 7946: The GeoJSON Format](https://www.rfc-editor.org/rfc/rfc7946.html), including WGS 84 longitude/latitude coordinate order and FeatureCollection members.
- [OGC KML 2.3](https://docs.ogc.org/is/12-007r2/12-007r2.html) and [OGC KML Standard](https://www.ogc.org/standard/kml/).
- [Google KMZ archive guidance](https://developers.google.com/kml/documentation/kmzarchives) for packaging KML in a KMZ file.
- [OGC API Features](https://ogcapi.ogc.org/features/) and [OGC API Routes](https://ogcapi.ogc.org/routes/) considered as upstream patterns; neither is selected as the provider or internal IFC contract.
- [OWASP SSRF Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html), Microsoft [`AllowAutoRedirect`](https://learn.microsoft.com/en-us/dotnet/api/system.net.http.socketshttphandler.allowautoredirect?view=net-10.0), [`ConnectCallback`](https://learn.microsoft.com/en-us/dotnet/api/system.net.http.socketshttphandler.connectcallback?view=net-10.0), and [HttpClient DNS guidance](https://learn.microsoft.com/en-us/dotnet/fundamentals/networking/http/httpclient-guidelines) consulted for outbound destination controls; neither supplied endpoint nor its DNS was inspected.
- Existing settings and secret-safe patterns: `web/src/pages/admin/ApplicationSection.tsx`, `web/src/pages/admin/NotificationSettingsPanel.tsx`, `src/NocIfc.Api/Controllers/ApplicationSettingsController.cs`, `src/NocIfc.Api/Contracts/IntegrationSettingsContracts.cs`, and `src/NocIfc.Infrastructure/Persistence/Sqlite/SqliteOperationalIntegrationSettingsStore.cs`.
