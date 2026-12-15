# Fiber Incident Console Contracts

## Authentication and permissions

All HTTP routes below require an active IFC session and the `Fiber Incident Console` page grant. Mutations also require the listed action grant:

| Capability | Permission |
|---|---|
| View active board, incident detail, and history | `Fiber Incident Console` |
| Create incident | `Action: Create Fiber Incidents` |
| Assign crews, update milestones, add/restore sections, add timeline notes | `Action: Manage Fiber Incidents` |
| Close incident | `Action: Close Fiber Incidents` |
| Read affected-party email contacts, create/edit/send incident communications | `Action: Send Fiber Incident Updates` |

The API enforces grants independently of frontend visibility. Incident email actions do not require the broader `Operational Email` page grant.

## REST surface

Base path: `/api/v1/fiber-incidents`. JSON uses camel-case fields. Timestamp inputs include an explicit offset; the API stores/returns UTC ISO 8601 and the UI displays `America/Chicago`.

| Method and path | Permission | Contract |
|---|---|---|
| `GET /active-board` | Page | Returns dispatched/deployed crew totals, unique active-span length and completeness, active incident age/restoration summaries, per-incident span overlays, and GIS link/route freshness. This compact response is polled every 3 seconds. |
| `GET /network-layer?bbox=west,south,east,north` | Page | Returns the authorized, region/viewport-scoped pre-rendered fiber-only GeoJSON layer as `application/geo+json`; `X-Source-Revision` and `X-Source-Retrieved-At` headers report freshness. No road geometry is included. The GIS request is bounded to 10 seconds, 20 MiB, and 5,000 features; an oversized extent must be narrowed rather than partially rendered. |
| `GET /reference-data/network-orders` | Page | Returns reference-directory row IDs, Network Order/Circuit IDs, and A/Z/company labels needed to associate an incident. |
| `GET /reference-data/email-contacts?circuitIds=...` | Page + Send Updates | `circuitIds` are comma-separated Network Orders/Circuits reference-directory row IDs. Returns only Fiber contacts associated with the requested linked circuit companies. |
| `POST /` | Create | Body: `{ "startedAt": "ISO-8601 with offset", "aLocation": "...", "zLocation": "...", "startSpliceId": "...", "endSpliceId": "...", "onSiteContactName": "...", "onSiteContactPhone": "...", "onSiteContactEmail": null, "circuitIds": [1], "initialCrews": [{ "crewType": "AECC", "companyName": null, "crewName": "...", "leadName": null, "email": null, "phone": null }] }`. `circuitIds` reference directory row IDs; `initialCrews` may be empty. Creates an active incident and snapshots selected circuits/crews. A confirmed invalid or ambiguous route returns `422` and creates no incident; a temporary GIS outage returns a saved incident with `routeState: "PENDING"`. |
| `GET /{incidentId}` | Page | Returns one incident with route snapshots, sections, crews, timeline, closure brief/reason, and KMZ state when present. Communication drafts and delivery attempts are read through the dedicated communication routes. |
| `GET /history?beforeId=&limit=100` | Page | Returns the most recently closed incidents; `limit` is 1–250. Closed details are loaded from `GET /{incidentId}`. |
| `GET /crew-identities` | Page | Returns selectable stable crew identities for the management panel, including available contact values. |
| `POST /crew-identities` | Manage Response | Creates a stable AECC or contractor crew identity for inline selection/assignment. |
| `POST /{incidentId}/crews` | Manage Response | Body includes `crewIdentityId`; creates an assignment and snapshots the identity's type/company/name/contact values. Returns `409` if the same identity is already assigned to another active incident. |
| `POST /{incidentId}/crews/{assignmentId}/milestones` | Manage Response | Body includes one milestone name and an explicit-offset timestamp. Rejects milestone sequences that are not nondecreasing. |
| `POST /{incidentId}/routes` | Manage Response | Body: `{ "startSpliceId": "...", "endSpliceId": "..." }`. Uses the GIS-provided splice identifiers and authoritative trace/relationship result to add a connected `ADDITIONAL` route to the incident, creating damaged state for its unique spans. The route must connect to existing incident topology; the original incident A/Z values do not change. If the source cannot confirm an ordered route, no spans are added and the response identifies the GIS condition. |
| `POST /{incidentId}/sections/restore-range` | Manage Response | Body includes `routeSnapshotId`, `startSpliceId`, and `endSpliceId`. Requires both splice points to be on the confirmed route and in route order. Marks every GIS span in the connected range restored in one transaction and records both endpoints in the timeline. Invalid or disconnected endpoints return `422` and change no spans. |
| `POST /{incidentId}/timeline` | Manage Response | Adds a non-empty text update (maximum 20,000 characters); actor/time are assigned by the service. |
| `GET /{incidentId}/communications` | Send Updates | Returns editable drafts, immutable delivery snapshots, and company-scoped previews. |
| `POST /{incidentId}/communications` | Send Updates | Creates an editable factual summary draft and snapshots Fiber-contact suggestions for linked circuit companies. |
| `PUT /{incidentId}/communications/{communicationId}` | Send Updates | Edits a draft's subject, body, and recipient groups before sending. Company circuit details are derived from incident snapshots; sent snapshots are immutable. |
| `POST /{incidentId}/communications/{communicationId}/send` | Send Updates | Sends the reviewed draft through Operational Email. Returns aggregate `SENT`, `PARTIAL`, or `FAILED` plus each company-scoped delivery result and linked message/delivery IDs. |
| `POST /{incidentId}/close` | Close | Body: `{ "confirmUnrestored": true|false, "closureReason": "..." }`. Unrestored sections require explicit confirmation and a non-empty closure reason (maximum 2,000 characters). Returns closure time, final brief, and KMZ state; GIS or KMZ failure does not undo closure. |
| `GET /{incidentId}/artifacts/kmz` | Page | Downloads the saved KMZ as `application/vnd.google-earth.kmz`, with no-store caching. An unavailable artifact returns `409` with its state and reason. |
| `POST /{incidentId}/artifacts/kmz/retry` | Close | Retries an `UNAVAILABLE` or `FAILED` artifact for a closed incident. Reuse saved route geometry where available; for missing geometry, query the currently verified and allowlisted GIS using the stored route endpoints and authoritative trace. Save only a complete KMZ and record its generation time/source revision. Do not change incident lifecycle, route snapshots, or restoration state. A ready artifact or non-closed incident returns `409`; unavailable/unverified GIS returns `503` and preserves the prior artifact state. |

Common outcomes: `401` no active session; `403` missing page/action grant; `404` unknown incident/child ID; `409` lifecycle/active-assignment conflict; `422` invalid fields, route IDs, geometry, range endpoints, or milestone order; `503` no current or last-good GIS network layer is available. The layer response includes its source revision and freshness. A saved incident with unavailable GIS is returned successfully with explicit pending state.

## GIS links in Application Settings

The GIS link editor lives under Settings → Application Settings. Reads and writes require the Settings & Admin page and `Tab: Settings -> Application Settings`; writes additionally require `Action: Manage Application Settings`.

| Method and path | Contract |
|---|---|
| `GET /api/v1/application-settings/gis-links` | Returns the configured link list (`id`, `name`, `endpointUrl`, `schemaJson`, derived `isEnabled`, and sanitized `status`) and `sharedCredentialConfigured`; never returns credential contents. A valid saved link is enabled automatically; there is no enable/disable control. `status` is one of `NOT_VERIFIED`, `AVAILABLE`, `UNAVAILABLE`, `AUTHENTICATION_FAILED`, `INVALID_CONFIGURATION`, `UNSUPPORTED_QUERY`, or `OVER_LIMIT`; it is read-only, process-local, and resets to `NOT_VERIFIED` after API restart. |
| `PUT /api/v1/application-settings/gis-links` | Replaces the link list atomically and accepts an optional `sharedCredentialJson`. Omitted credential input retains the existing shared value; explicit `null` clears it. Credentials apply to every configured link. |

The only v1 feature URLs permitted are `https://gis.aecc.com/arcgis/rest/services/Fiber/CrescentLink_Layer/FeatureServer/3` (`sdm_SplicePoint`) and `https://gis.aecc.com/arcgis/rest/services/Fiber/CrescentLink_Layer/FeatureServer/0` (`sdm_Cable`). Require HTTPS and the exact host/path; reject other hosts/paths, embedded credentials, query/fragment components, and IP-literal hosts. Additional feature URLs require a reviewed server-side allowlist change. The schema mappings are editable per link, but their feature-layer destinations are fixed for v1.

Each `schemaJson` is a source-to-IFC field map for its layer. The mapping object contains `sourceWkid` and a `fields` object keyed by IFC roles. Point mappings require `featureId`, `displayName`, and `pointKind`, plus `pointKindValues` mapping the GIS owner's coded `Subtype` values to `SPLICE_POINT` or `HANDHOLE`. The supplied artifacts do not establish numeric `Subtype` values; do not assume production codes. Unknown source values are rejected as unsupported rather than guessed. Cable mappings require `featureId`, `spanId`, `displayName`, and `measuredLengthM`. Mapping values are source field names from metadata, not sample feature values. Map `sdm_Cable.meters` to measured length; zero/null maps to unknown and `Mileage`, `Kilometers`, or `Shape__Length` are not substitutes. The supplied metadata reports WKID 26915, JSON/GeoJSON/PBF query formats, pagination, and `maxRecordCount=2000`.

The links share one separately stored login-credential payload. The expected auth flow exchanges those credentials for access tokens, but the GIS owner must confirm the token authority, request format, scope/binding, and expiry before live calls; until then the status is `NOT_VERIFIED` and no GIS request is sent. Token/trace URLs are deployment-owned configuration, not user-editable GIS link URLs; each approved destination is separately allowlisted by the server. Link definitions and mappings are parsed and bounded before saving. Invalid JSON, duplicate IDs, missing endpoint/required mapping values, or URLs outside the v1 allowlist return `422` and leave the last valid configuration in place. Credentials are write-only and excluded from settings reads, audit details, and logs. Settings reads and writes never probe GIS.

GIS URLs are server-side request targets. The API validates the v1 URL allowlist before each request, keeps TLS verification enabled, disables automatic redirects, and rejects every 3xx. It MUST NOT forward login credentials or tokens to a redirect destination. Any separately approved token/trace URL must be added to the server-side allowlist before calls. Link failures remain isolated and are reported by link ID; settings reads and saves do not make outbound requests.

At connection time, resolve A/AAAA records and connect only to addresses approved for the exact allowlisted host. Reject loopback, link-local, metadata, multicast, unspecified, and other special-purpose addresses. If the owner expects `gis.aecc.com` to resolve to a private range, require its explicitly approved range before enabling live access; do not broadly allow private destinations.

## GIS provider boundary

The provider-specific adapter is internal to Infrastructure; GIS credentials and vendor formats never reach the browser. Query `sdm_SplicePoint` and `sdm_Cable` read-only. Honor the source page limit of 2,000 records using pagination and stable OID ordering; aggregate responses remain limited to 10 seconds, 20 MiB, and 5,000 features. Request GeoJSON in WKID 4326 or reproject from source WKID 26915. Route and base-layer responses are `application/geo+json` and use RFC 7946. The GIS owner must identify the authoritative trace/relationship operation and response fields that return ordered cable span IDs between GIS-provided start/end splice IDs; layer metadata alone is not sufficient. Until confirmed, live routes remain unavailable. The normalized route response includes:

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

The `route` member is IFC metadata; each feature remains ordinary GeoJSON. Coordinates are 2D WGS 84 longitude/latitude in that order. Start/end splice IDs come from GIS features, and an authoritative GIS trace/relationship result supplies ordered span IDs and connectivity; the client does not infer a path from proximity. For `sdm_Cable`, normalized `measuredLengthM` comes from `meters`; zero/null becomes null and no geometry-derived length is used. `totalMeasuredLengthM` is nullable when the source has no measured length. The adapter reports unavailable, invalid, disconnected, ambiguous, malformed, timed-out, and over-limit results distinctly; no partial route is saved as confirmed.

## KMZ artifact

The closure artifact is a ZIP-compatible KMZ with one root-level `doc.kml`. The KML contains a folder for the incident, one placemark per span/route point, source names, geometry, and `ExtendedData` for incident ID, span ID, sequence, measured length, and restoration state. It contains no contractor contact values or recipient addresses. It is generated from saved incident snapshots, is limited to 20 MiB, and is retained with a checksum and GIS source revision. ZIP/XML validation failure records an unavailable/failed state without blocking closure.

## Email delivery behavior

An incident communication stores an editable draft and recipient snapshot before send. The service uses the existing Operational Email sender/history and links every resulting message and delivery ID to the incident. Circuit-bearing messages are grouped by company and include only that company's linked circuits/A/Z details. The operator sees the full recipients and content before sending. Partial delivery is explicit and retry creates new history; no failed attempt is represented as successful.
