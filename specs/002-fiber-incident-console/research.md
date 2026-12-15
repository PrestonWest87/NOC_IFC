# Research: Fiber Incident Console

## Findings

- The latest `dev` tree has no fiber GIS client, splice/span topology, or fiber route geometry. The GIS owner supplied metadata for `sdm_SplicePoint` at FeatureServer layer 3 and `sdm_Cable` at layer 0: both use WKID 26915, support JSON/GeoJSON/PBF, advertise pagination, and have `maxRecordCount=2000`. The point layer includes `GlobalID`, `stationID`, and `Subtype`; the cable layer includes `GlobalID`, `Span_ID`, `Section_ID`, `Route_Sec`, and length fields. No live endpoint request or feature records were accessed; the supplied artifacts do not establish coded values for `Subtype`, so IFC must not assume numeric subtype meanings. Resource Allocation exposes fiber-site points and current allocation status, while Network Orders/Circuits stores A/Z labels and circuit identifiers but no route geometry or lengths.
- Both supplied layers report `HasZ=false` and `HasM=false`, and advertise GeoJSON output. The provider can normalize returned geometries to 2D WGS 84 GeoJSON without losing Z/M ordinates.
- The user selected `sdm_Cable.meters` as the source-measured length. Treat zero and null as unknown; do not substitute `Mileage`, `Kilometers`, or geometry-derived `Shape__Length` for restoration calculations. Convert valid meters to miles/kilometers for display.
- The supplied layer metadata does not list cable `from/to` splice IDs. Route connectivity must come from an authoritative GIS trace or relationship result that returns ordered spans. If the owner cannot confirm that operation/relationship, do not infer connectivity from coordinate proximity; keep the route unconfirmed.
- GIS login credentials will be configured in Application Settings. The expected flow exchanges those credentials for GIS access tokens, but the token authority, request format, scope, and renewal rules remain unconfirmed. Live requests must remain blocked until the GIS owner confirms the exact flow and provides approved nonproduction verification.
- The active backend is a C# modular monolith with Domain, Application, Infrastructure, API, Worker, Webhook, and Migrator projects. EF Core owns schema changes; existing feature stores use explicit SQLite adapters. The React map stack already includes MapLibre and Deck.gl.
- `ConusMap` explicitly adds two Arkansas roadway layers, so the incident console needs a roadless map variant scoped to this page. Shared maps must keep their current defaults.
- Resource Allocation polls every 30 seconds; the AIOps board polls every 10 seconds. Neither meets the feature's five-second cross-user update target. The AIOps WebSocket is restricted to AIOps permissions and should not become an incident event channel.
- Existing Network Order/Circuit and Fiber contact directories are available through settings use cases. Operational Email already persists message and delivery snapshots and uses the configured sender; its current Fiber Outage follow-ups require a sent outage source and some company-routed previews are read-only.

## Decisions

### 1. Keep the feature inside the existing C# modular monolith

**Decision**: Add incident-specific Domain records and rules, Application commands/queries and narrow ports, Infrastructure GIS and SQLite adapters, a feature-scoped API controller, and a React page. Use EF Core for the forward schema migration and model snapshot; use the existing explicit SQLite-store pattern for feature queries and transactional writes. Do not add a new host or project.

**Rationale**: This follows the documented dependency direction and keeps the feature compatible with the existing API, shared SQLite database, Migrator, permission catalog, and React SPA.

**Alternatives considered**:

- A separate incident service or project: rejected because the API and data are already shared by the existing modular monolith and no independent deployment requirement was requested.
- Reusing Resource Allocation personnel, equipment, or site status as incident state: rejected because those records describe allocation/readiness, not incident-specific crew identity, dispatch milestones, restored spans, or closed history.

### 2. Use an ArcGIS REST adapter behind a normalized GIS boundary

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

**Decision**: Reuse `MapContainer`, `ConusMap`, MapLibre, and Deck.gl. Add a roadless option that omits only `ConusMap`'s explicit primary/secondary road layers; retain existing behavior for every current caller. Add a page-local base-style control, separate from incident-state colors. Convert viewport bounds from WGS 84 to source WKID 26915 for GIS queries, and request GeoJSON projected to WKID 4326 for rendering. Render the fiber-only base network as a versioned, region/viewport-scoped layer; render incident spans as separate pickable overlays with status color and per-incident identity. Honor 2,000-record source pages and the 10-second/20 MiB/5,000-feature aggregate bounds; narrow the viewport or report unavailable rather than rendering a partial network.

**Rationale**: The existing map has local MapLibre/Deck.gl rendering and versioned `/maps/` assets, but no fiber topology. Separating the base layer and incident overlays lets operators adjust the base appearance without changing incident status colors. Production network topology must not be committed to the repository; the GIS/cache delivery path must remain access-controlled.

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
- Reuse the global AIOps timeline as the sole incident history: rejected because it does not own fiber spans, contractor contacts, restoration state, or incident lifecycle.

### 6. Reuse Operational Email's sender and delivery history, not its Fiber Outage follow-up source

**Decision**: Add an incident-scoped draft/send use case that uses the existing Operational Email send/history/sender path and links all resulting message/delivery IDs to the incident. Keep the incident page's own send action; do not require the broader Operational Email page grant. Partition circuit-bearing deliveries by company and reuse the existing circuit-scoped disclosure rules. Save the editable incident draft and recipient snapshot before attempting delivery.

**Rationale**: The existing high-level Operational Email path records sender, recipients, message content, timestamps, and delivery outcomes. The low-level sender alone would require duplicating this history. Existing Fiber Outage Update is not suitable as a source because it requires a successfully sent outage, and its company-specific preview is not editable as required by the incident workflow.

**Alternatives considered**:

- Add a second SMTP client/provider: rejected because the current sender is already shared and centrally configured.
- Reuse Fiber Outage Update as-is: rejected because an incident may not have an Operational Email Fiber Outage source and the current source workflow does not meet the editable incident-draft requirement.
- Send to all companies in one circuit-bearing message: rejected because it can expose one company's circuit details to another company's recipients.

### 7. Generate the closure brief and KMZ from saved incident snapshots

**Decision**: Generate a factual text brief from saved incident fields and timeline entries, without depending on an AI provider. At closure, use saved GIS snapshots to write a KML 2.2-compatible subset and package a root-level `doc.kml` as KMZ. Use .NET `XmlWriter` and `ZipArchive`; store the artifact with incident history as a SQLite BLOB with a 20 MiB cap, matching the existing combined Operational Email attachment bound so the existing full SQLite backup includes it. If geometry was unavailable at closure, an explicit authorized retry may query the currently verified GIS using the stored route endpoints and authoritative trace, then save a new KMZ snapshot with the returned source revision and generation time. The retry never changes the closed incident's route snapshots, span restoration state, or lifecycle. If source data or generation remains unavailable or the cap is exceeded, retain an unavailable/failed state and allow another retry without blocking closure.

**Rationale**: A factual template is deterministic and remains available during AI outages. A saved snapshot gives the artifact a clear relationship to the route known for the incident. Built-in .NET APIs avoid a new KML dependency, and database storage preserves the artifact across full backup/restore.

**Alternatives considered**:

- Generate the archive from a fresh GIS query at download time: rejected because it could change archived geometry after closure or fail later.
- Store production KMZ files outside the SQLite backup: rejected because a successful database restore could then lose history artifacts.
- Add a third-party KML library: rejected because the required KML subset is small and the standard library can safely escape XML and package the file.

### 8. Add incident-specific grants and auditable, least-privilege actions

**Decision**: Add a page grant plus separate create, manage-response, close, and send-update actions in `contracts/permission_catalog.json`. Enforce them on every feature route. Do not grant the new page/actions to existing custom roles or the default analyst role automatically; administrators assign the required grants. Record actor/time and event type in the incident timeline and global audit without copying contact details, recipient lists, or message bodies into global audit details.

**Rationale**: Fiber topology, on-site contacts, and external emails are sensitive operational data. Existing UI visibility is not an authorization boundary; the permission catalog is enforced by the API.

**Alternatives considered**:

- Requiring the broad Operational Email page grant for incident sends: rejected because users need a narrow incident-specific send capability.
- Giving all Resource Allocation users incident mutation rights: rejected because staffing/allocation and damage/closure/email authority are different responsibilities.

### 9. Configure the supplied GIS links in existing Application Settings

**Decision**: Add a GIS Links editor under Settings → Application Settings. Reads require the existing Settings & Admin page and Application Settings tab; writes additionally require `Action: Manage Application Settings`. Extend `SystemConfig` with one JSON link-list setting and one shared login-credential payload through a forward EF migration. Each link has a source-field mapping JSON and is enabled automatically when its configuration validates; do not add an enable/disable toggle. Return read-only, sanitized per-link status from API-process memory, initialized to `NOT_VERIFIED` after restart; do not probe on settings reads/saves or add database status columns. Return `isEnabled` as derived state and never return credential contents. Do not copy credentials into link JSON or logs. The expected token-exchange flow remains an owner-confirmation gate; until confirmed, links report `NOT_VERIFIED` and no live requests are sent.

**Rationale**: This reuses the established Application Settings and write-only secret-read patterns. One shared credential avoids duplication while separate mappings preserve the two layer contracts. Derived enabled state avoids an unrequested setting; process-local health avoids persisting transient diagnostic details. A malformed update must leave the last valid configuration in place.

The user expects the configured login credentials to be exchanged for GIS access tokens, but the GIS owner has not confirmed the deployment type, token authority, request format, token binding, scope, or expiry. Do not assume a token or send login credentials directly to a FeatureServer. Verify the flow with the GIS owner's approved nonproduction configuration before enabling live requests. Write-only settings do not imply field-level encryption at rest; follow the existing `SystemConfig` secret-handling contract and keep secrets out of ordinary reads, logs, and version control.

**Alternatives considered**:

- One schema shared across both FeatureServer layers: rejected because the user states each link has its own schema.
- Credentials embedded in the pasted link/schema JSON: rejected because credentials must not be returned in ordinary settings reads or accidentally copied into logs/config exports.
- A separate settings page or provider-specific UI for each layer: rejected because the current Settings → Application Settings surface already supports integration settings and a single managed shared credential.

### 10. Fail closed on GIS authentication and report link status without a new status table

**Decision**: Store the GIS owner's login credentials separately in the existing write-only Application Settings path. The expected integration exchanges them for access tokens, but the token authority, request format, scope/binding, and expiry are not known. Public ArcGIS documentation describes standalone Server token generation as well as Enterprise Portal OAuth/token flows; deployment type/federation cannot be inferred from layer metadata. Do not send live requests or attempt a guessed authentication flow until the owner confirms it and provides approved nonproduction verification. A valid saved link is enabled automatically; expose sanitized per-link status as read-only process-local state, initialized to `NOT_VERIFIED` on API startup. Settings reads and writes never probe the links, and no new status database columns/table are added.

**Rationale**: This preserves the user's single shared credential requirement, avoids a speculative toggle/status schema, and prevents credentials or guessed authentication from reaching an unapproved target. Link status is operational feedback, not incident history.

**Alternatives considered**:

- Persisting per-link health in `SystemConfig` or a new table: rejected because no status history or restart persistence was requested.
- Enabling a configured link before the authentication flow is confirmed: rejected because it could send credentials incorrectly or expose a false health state.

### 11. Restrict server-side GIS request destinations

**Decision**: For v1 feature queries, allow only the two supplied HTTPS layer URLs on the exact `gis.aecc.com` host. Reject userinfo, query/fragment components, IP-literal hosts, other host/path values, and all redirects. Validate DNS destinations at connection time and pin the connection to approved addresses; reject loopback, link-local, metadata, multicast, unspecified, and other special-purpose addresses. If the owner expects this host to resolve privately, require an explicitly approved address range before enabling live calls. Any separate token or trace endpoint must be owner-approved and explicitly allowlisted before use; feature credentials/tokens are never forwarded to redirect targets.

**Rationale**: An Application Settings URL becomes a server-side request target, and requests may carry a shared login credential or token. Limiting v1 destinations to the supplied layers avoids turning the integration editor into a general URL fetcher while preserving the requested two-link configuration.

**Alternatives considered**:

- Accepting any administrator-supplied HTTP(S) URL: rejected because the server would send requests from a privileged network context and could expose shared credentials to an unintended host.
- Following redirects and relying on header stripping: rejected because redirect destinations are not part of the confirmed GIS contract.

### 12. Serialize changes to the shared incident persistence port

**Decision**: Keep one Application-owned `IFiberIncidentStore`. Each story's Application work defines its port methods and result DTOs before the Infrastructure SQLite adapter implements them. Serialize shared store/controller work in board → response → communication → closure order and EF context/migration/model-snapshot work in initial incident → communication → closure order; parallel work is limited to separate UI and QA files after each contract is stable.

**Rationale**: Existing Application features use narrow Application-owned stores implemented by explicit SQLite adapters, and a single feature store avoids duplicating transaction and audit behavior. The same concrete files serve multiple stories, so parallel store/controller edits would conflict.

**Alternatives considered**:

- Give each story a separate SQLite store: rejected because incident mutations share snapshots, timeline/audit transactions, and active crew/span invariants.
- Edit Application port signatures and SQLite implementations concurrently: rejected because the adapter must implement the finalized port contract.

## External implementation dependency

The layer metadata and field names are known, but actual feature values, the authenticated route-trace/relationship contract, and the exact token exchange are not. Before live calls, the GIS owner must confirm the trace/relationship query and its ordered-span response, token authority/request/scope/expiry, approved nonproduction credentials, and the expected DNS destinations for `gis.aecc.com` (including an approved range if it resolves privately). Do not probe the supplied URLs. Use deterministic fixtures with the listed field names and public ArcGIS documentation until authorized nonproduction access is available.

## References

- Project boundaries and migration ownership: [`Documentation/ARCHITECTURE.md`](../../Documentation/ARCHITECTURE.md), [`Documentation/MIGRATION_COMPATIBILITY.md`](../../Documentation/MIGRATION_COMPATIBILITY.md), and [`AGENTS.md`](../../AGENTS.md).
- Existing map implementation: `web/src/components/ConusMap.tsx`, `web/src/components/MapContainer.tsx`, `web/src/pages/resources/BoardTab.tsx`, and `web/src/pages/regional-grid/GeospatialTab.tsx`.
- Existing email, directory, permission, and persistence patterns: `src/NocIfc.Application/Features/OperationalEmail/`, `src/NocIfc.Application/Features/Settings/SettingsReferenceDirectoryCommands.cs`, `src/NocIfc.Api/Authorization/PermissionFilters.cs`, and `src/NocIfc.Infrastructure/Persistence/Sqlite/SqliteResourceStore.cs`.
- Existing Operational Email bounds and retention behavior: [`Documentation/API.md`](../../Documentation/API.md) and `src/NocIfc.Application/Features/OperationalEmail/`.
- [RFC 7946: The GeoJSON Format](https://www.rfc-editor.org/rfc/rfc7946.html), including WGS 84 longitude/latitude coordinate order and FeatureCollection members.
- [OGC KML 2.3](https://docs.ogc.org/is/12-007r2/12-007r2.html) and [OGC KML Standard](https://www.ogc.org/standard/kml/).
- [Google KMZ archive guidance](https://developers.google.com/kml/documentation/kmzarchives) for packaging KML in a KMZ file.
- [OGC API Features](https://ogcapi.ogc.org/features/) and [OGC API Routes](https://ogcapi.ogc.org/routes/) considered as upstream patterns; neither is selected as the provider or internal IFC contract.
- [Esri Feature Service Layer](https://developers.arcgis.com/rest/services-reference/enterprise/layer-feature-service/), [Esri Query (Feature Service/Layer)](https://developers.arcgis.com/rest/services-reference/enterprise/query-feature-service-layer/), [Esri Output Formats](https://developers.arcgis.com/rest/services-reference/enterprise/output-formats/), and [Esri Generate Token](https://developers.arcgis.com/rest/services-reference/enterprise/generate-token/) consulted for generic FeatureServer behavior only; neither supplied endpoint was accessed.
- [Esri Feature Service Relationships](https://developers.arcgis.com/rest/services-reference/enterprise/relationships-feature-service/), [Query Related Records](https://developers.arcgis.com/rest/services-reference/enterprise/query-related-records-feature-service/), [Utility Network Trace](https://developers.arcgis.com/rest/services-reference/enterprise/trace-utility-network-server/), and [Trace Network Trace](https://developers.arcgis.com/rest/services-reference/enterprise/trace-trace-network-server/) consulted for possible authoritative connectivity mechanisms; availability on the supplied service is unconfirmed.
- [OWASP SSRF Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html), Microsoft [`AllowAutoRedirect`](https://learn.microsoft.com/en-us/dotnet/api/system.net.http.socketshttphandler.allowautoredirect?view=net-10.0), [`ConnectCallback`](https://learn.microsoft.com/en-us/dotnet/api/system.net.http.socketshttphandler.connectcallback?view=net-10.0), and [HttpClient DNS guidance](https://learn.microsoft.com/en-us/dotnet/fundamentals/networking/http/httpclient-guidelines) consulted for outbound destination controls; neither supplied endpoint nor its DNS was inspected.
- Existing settings and secret-safe patterns: `web/src/pages/admin/ApplicationSection.tsx`, `web/src/pages/admin/NotificationSettingsPanel.tsx`, `src/NocIfc.Api/Controllers/ApplicationSettingsController.cs`, `src/NocIfc.Api/Contracts/IntegrationSettingsContracts.cs`, and `src/NocIfc.Infrastructure/Persistence/Sqlite/SqliteOperationalIntegrationSettingsStore.cs`.
