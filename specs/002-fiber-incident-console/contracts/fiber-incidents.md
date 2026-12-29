# Fiber Incident Console Contracts

## Authentication and permissions

All HTTP routes below require an active IFC session and `page.fiber-incidents` (`Fiber Incident Console`). Mutations also require the listed stable action ID:

| Capability | Permission |
|---|---|
| View active board, incident detail, and history | `page.fiber-incidents` |
| Read company and crew-type configuration | `page.fiber-incidents` |
| Create incident | `fiber.incidents.create` |
| Configure companies/types, assign or edit groups, update milestones, add circuits, add/restore sections, add timeline notes | `fiber.incidents.manage` |
| Close incident | `fiber.incidents.close` |
| Manually generate or regenerate an AI incident brief | `reports.generate` |
| Read affected-party email contacts, create/edit/send incident communications | `fiber.incidents.communications.send` |

The API enforces grants independently of frontend visibility. Incident email actions do not require the broader `Operational Email` page grant.

## REST surface

Base path: `/api/v1/fiber-incidents`. JSON uses camel-case fields. Timestamp inputs include an explicit offset; the API stores/returns UTC ISO 8601 and the UI displays `America/Chicago`.

| Method and path | Permission | Contract |
|---|---|---|
| `GET /active-board` | Page | Returns dispatched/deployed crew totals, unique active-span length and completeness, active incident age/restoration summaries, per-incident span overlays, and network-source readiness/freshness. This compact response is polled every 3 seconds. |
| `GET /companies` | Page | Returns the configured companies and name-only crew types. Lead contacts are stored on incident groups, not reused from configuration. |
| `POST /companies` | Manage Response | Body: `{ "name": "FiberCo" }`. Creates a company; names are trimmed, required, at most 128 characters, and unique case-insensitively. |
| `PUT /companies/{companyId}` | Manage Response | Same body/rules as create. Renaming configuration does not alter existing incident group snapshots. |
| `DELETE /companies/{companyId}` | Manage Response | Deletes only a company with no configured crew types; otherwise returns `409`. |
| `POST /companies/{companyId}/crew-types` | Manage Response | Body: `{ "name": "Splicing" }`. Names are unique case-insensitively within the company and at most 128 characters. |
| `PUT /companies/{companyId}/crew-types/{crewTypeId}` | Manage Response | Same body/rules as create. Renaming configuration does not alter existing incident group snapshots. |
| `DELETE /companies/{companyId}/crew-types/{crewTypeId}` | Manage Response | Deletes only a crew type not used by an incident group; otherwise returns `409`. |
| `GET /network-layer?bbox=west,south,east,north` | Page | Returns the authorized, region/viewport-scoped pre-rendered fiber-only GeoJSON layer as `application/geo+json`; `X-Source-Revision` and `X-Source-Retrieved-At` headers report freshness. No road geometry is included. Future source requests are bounded to 10 seconds, 20 MiB, and 5,000 features; an oversized extent must be narrowed rather than partially rendered. |
| `GET /reference-data/network-orders` | Page | Returns reference-directory row IDs, Network Order/Circuit IDs, and A/Z/company labels needed to associate an incident. |
| `GET /reference-data/email-contacts?circuitIds=...` | Page + Send Updates | `circuitIds` are comma-separated Network Orders/Circuits reference-directory row IDs. Returns only Fiber contacts associated with the requested linked circuit companies. |
| `POST /` | Create | Body includes `startedAt` (ISO-8601 with offset), incident endpoints/contact, `circuitIds`, and optional `initialCrewGroups: [{ "crewTypeId": 4, "crewCount": 2, "leadNames": ["Roster One", "Roster Two"], "leadName": "Alex Smith", "phone": "+1 501 555 0101", "email": null }]`. `circuitIds` reference directory row IDs. Groups must use configured crew types, have a count from 1–500, one to 20 unique roster names, and at least one valid phone or single email; the primary `leadName` may be blank. Invalid contact input returns `422` field errors such as `initialCrewGroups[0].phone`. Each incident may contain at most one group per crew type. Creates an active incident and snapshots selected circuits, company/type labels, counts, roster, and lead contact. A confirmed invalid or ambiguous source route returns `422` and creates no incident; an unavailable/unverified source returns a saved incident with `routeState: "PENDING"`. |
| `GET /{incidentId}` | Page | Returns one incident with route and circuit snapshots, affected sections, counted `crewGroups` (company/type name snapshots, count, `leadNames` roster, primary `leadName`/`phone`/`email`, and milestones), timeline, factual closure brief/reason, and KMZ state when present. It does not expose the retired individual crew roster. Communication drafts and delivery attempts are read through the dedicated communication routes. |
| `GET /history?beforeId=&limit=100` | Page | Returns the most recently closed incidents; `limit` is 1–250. Closed details and saved AI briefs are loaded from `GET /{incidentId}` and `GET /{incidentId}/brief`. |
| `GET /{incidentId}/brief` | Page | Returns the latest saved AI brief as `{ "content": ..., "generated_at": ... }`; both values are null before the first successful generation, and unknown incidents return 404. |
| `POST /{incidentId}/brief/generate` | Page + `reports.generate` | Starts a background AI generation and returns `{ "status": "started", "generation_id": "..." }`. Poll `GET /brief/status?generation_id=...`. A failed or empty run preserves the last saved brief. |
| `POST /{incidentId}/circuits` | Manage Response | Body: `{ "circuitIds": [44, 45] }`. Accepts 1–250 unique positive reference-directory row IDs and appends their Network Order/Circuit values to the active incident as immutable snapshots, in request order. Invalid/unknown IDs return `422`, an already-linked circuit returns `409`, and a closed incident returns `404`. |
| `POST /{incidentId}/crew-groups` | Manage Response | Body: `{ "crewTypeId": 4, "crewCount": 2, "leadNames": ["Roster One", "Roster Two"], "leadName": "Alex Smith", "phone": "+1 501 555 0101", "email": null }`. Adds one counted group for a configured crew type, snapshots its company/type labels, and returns `409` if that type already has a group on the incident. The group must have a valid phone or single email; the primary lead name is optional. Contact validation errors identify the affected request field. |
| `PUT /{incidentId}/crew-groups/{crewGroupId}` | Manage Response | Body: `{ "crewCount": 3, "leadNames": ["Roster One"], "leadName": "", "phone": "+1 501 555 0101", "email": null }`. Updates count, roster, and the existing group's lead contact; the phone-or-email requirement still applies. Released groups cannot be edited. |
| `POST /{incidentId}/crew-groups/{crewGroupId}/milestones` | Manage Response | Body: `{ "milestone": "DISPATCHED" }`. Supported values are `DISPATCHED`, `ON_SITE`, `WORK_STARTED`, `WORK_COMPLETED`, and `RELEASED`. The server assigns the current UTC time; clients cannot submit milestone timestamps. Milestones must be nondecreasing. `RELEASED` is terminal, does not require `WORK_COMPLETED`, and returns `409` for later edits or milestones. |
| `POST /{incidentId}/routes` | Manage Response | Body: `{ "startSpliceId": "...", "endSpliceId": "..." }`. Uses mapped source splice identifiers and validated cable from/to topology to add a connected `ADDITIONAL` route to the incident, creating damaged state for its unique spans. On success, returns refreshed incident detail including the new affected sections, so the open Affected spans list can update without reopening. The route must connect to existing incident topology; the original incident A/Z values do not change. If the source cannot confirm an ordered route, no spans are added and the response identifies the source condition. |
| `POST /{incidentId}/sections/restore-range` | Manage Response | Body includes `routeSnapshotId`, `startSpliceId`, and `endSpliceId`. Requires both splice points to be on the confirmed route and in route order. Marks every source span in the connected range restored in one transaction and records both endpoints in the timeline. Invalid or disconnected endpoints return `422` and change no spans. |
| `POST /{incidentId}/timeline` | Manage Response | Adds a non-empty text update (maximum 20,000 characters); actor/time are assigned by the service. |
| `GET /{incidentId}/communications` | Send Updates | Returns editable drafts, immutable delivery snapshots, and company-scoped previews. |
| `POST /{incidentId}/communications` | Send Updates | Creates an editable factual summary draft and snapshots Fiber-contact suggestions for linked circuit companies. |
| `PUT /{incidentId}/communications/{communicationId}` | Send Updates | Edits a draft's subject, body, and recipient groups before sending. Company circuit details are derived from incident snapshots; sent snapshots are immutable. |
| `POST /{incidentId}/communications/{communicationId}/send` | Send Updates | Sends the reviewed draft through Operational Email. Returns aggregate `SENT`, `PARTIAL`, or `FAILED` plus each company-scoped delivery result and linked message/delivery IDs. |
| `POST /{incidentId}/close` | Close | Body: `{ "confirmUnrestored": true|false, "closureReason": "..." }`. Unrestored sections require explicit confirmation and a non-empty closure reason (maximum 2,000 characters). Returns the closed detail, factual close-out, KMZ state, and `briefGenerationId`. After the close commits, AI brief generation starts in the background; LLM latency/failure does not undo closure. |
| `GET /{incidentId}/artifacts/kmz` | Page | Downloads the saved KMZ as `application/vnd.google-earth.kmz`, with no-store caching. An unavailable artifact returns `409` with its state and reason. |
| `POST /{incidentId}/artifacts/kmz/retry` | Close | Retries an `UNAVAILABLE` or `FAILED` artifact for a closed incident. Reuse saved route geometry where available; for missing geometry, query the configured SQL source using stored route endpoints and validated topology. Save only a complete KMZ and record its generation time/source revision. Do not change incident lifecycle, route snapshots, or restoration state. A ready artifact or non-closed incident returns `409`; an unavailable/unverified source returns `503` and preserves the prior artifact state. |

Common outcomes: `401` no active session; `403` missing page/action grant; `404` unknown incident/child ID; `409` lifecycle, duplicate group, referenced configuration deletion, or released-group conflict; `422` invalid fields, route IDs, geometry, range endpoints, or milestone order; `503` no current or last-good network layer is available. The layer response includes its source revision and freshness. A saved incident with an unavailable source is returned successfully with explicit pending state.

## SQL Server data source in Application Settings

The Fiber Network Database panel lives under Settings → Application Settings. Reads require the Settings & Admin page and `Tab: Settings -> Application Settings`; connection changes, connection tests, column discovery, and table mapping writes require `Action: Manage Application Settings`.

| Method and path | Contract |
|---|---|
| `GET /api/v1/application-settings/fiber-network-database` | Returns the SQL Server target (server name, IP, instance, optional port/catalog, username), configured point/cable tables, and `passwordConfigured`; never returns the password. |
| `PUT /api/v1/application-settings/fiber-network-database/connection` | Saves connection details and an optional password. Password omission retains the saved password; `clearPassword: true` clears it. The optional catalog uses the login's default database when blank. |
| `POST /api/v1/application-settings/fiber-network-database/test-connection` | Opens a TLS-validated SQL connection and executes only `SELECT 1`; returns a sanitized status, never a connection string or SQL exception text. |
| `POST /api/v1/application-settings/fiber-network-database/discover-columns` | Body: `{ "schemaName": "dbo", "tableName": "FiberCable" }`. Executes a parameterized `SELECT TOP (501)` from `INFORMATION_SCHEMA.COLUMNS`; returns column names/types/nullability/ordinal and no row data. |
| `PUT /api/v1/application-settings/fiber-network-database/tables` | Replaces up to ten manually entered point/cable table mappings, including required ICM roles and optional selected columns. |

The connection uses SQL Authentication, server/IP/instance details, `Encrypt=Mandatory`, certificate validation, and `ApplicationIntent=ReadOnly`. A supplied TCP port bypasses SQL Browser; otherwise a named instance requires SQL Browser/UDP 1434 and its resolved TCP port. The account must be configured outside IFC with read-only table access and metadata visibility. IFC exposes no SQL text input and sends no insert, update, delete, DDL, or schema-changing command. Table and schema names are parameters to metadata reads, not interpolated SQL.

Table `schemaJson` contains a `sourceWkid`, `geometryMode`, `fields` role map, optional `selectedFields`, and point `pointKindValues`. Point roles include stable ID, display name, point kind, and either a spatial/WKT geometry column or latitude/longitude columns. Cable roles include stable feature/span IDs, display name, measured length, from/to node IDs, and a spatial/WKT geometry column. Runtime map/route queries remain fail-closed until geometry and connectivity mappings are confirmed; incidents stay pending rather than inferring a route.

The legacy `gis_*` columns remain in SQLite for compatibility, but the `/application-settings/gis-links` HTTP routes have been removed and the current UI/runtime source does not use them.

```json
{
  "type": "FeatureCollection",
  "route": {
    "startSpliceId": "SPL-100",
    "endSpliceId": "SPL-220",
    "totalMeasuredLengthM": 4828.0,
    "retrievedAt": "2026-12-11T18:00:00Z",
    "sourceRevision": "revision-id"
  },
  "features": [
    {
      "type": "Feature",
      "id": "SPAN-101",
      "properties": {
        "kind": "span",
        "name": "North feeder 101",
        "sequence": 1,
        "fromNodeId": "SPL-100",
        "toNodeId": "SPL-120",
        "measuredLengthM": 2414.0
      },
      "geometry": {
        "type": "LineString",
        "coordinates": [[-92.27, 34.75], [-92.26, 34.76]]
      }
    },
    {
      "type": "Feature",
      "id": "HH-17",
      "properties": { "kind": "handhole", "name": "Handhole 17", "onSpanId": "SPAN-101" },
      "geometry": { "type": "Point", "coordinates": [-92.26, 34.76] }
    }
  ]
}
```

The `route` member is IFC metadata; each feature remains ordinary GeoJSON. Coordinates are 2D WGS 84 longitude/latitude in that order. Start/end splice IDs come from configured point-table rows; mapped cable from/to columns define connectivity, and the client does not infer a path from proximity. Normalized `measuredLengthM` comes from the configured source-measured length column; zero/null becomes null and no geometry-derived length is used. `totalMeasuredLengthM` is nullable when the source has no measured length. The adapter reports unavailable, invalid, disconnected, ambiguous, malformed, timed-out, and over-limit results distinctly; no partial route is saved as confirmed.

## KMZ artifact

The closure artifact is a ZIP-compatible KMZ with one root-level `doc.kml`. The KML contains a folder for the incident, one placemark per span/route point, source names, geometry, and `ExtendedData` for incident ID, span ID, sequence, measured length, and restoration state. It contains no lead/contact values or recipient addresses. It is generated from saved incident snapshots, is limited to 20 MiB, and is retained with a checksum and source revision. ZIP/XML validation failure records an unavailable/failed state without blocking closure.

## Email delivery behavior

An incident communication stores an editable draft and recipient snapshot before send. The service uses the existing Operational Email sender/history and links every resulting message and delivery ID to the incident. Circuit-bearing messages are grouped by company and include only that company's linked circuits/A/Z details. The operator sees the full recipients and content before sending. Partial delivery is explicit and retry creates new history; no failed attempt is represented as successful.
