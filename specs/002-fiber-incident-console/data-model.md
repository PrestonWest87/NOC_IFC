# Data Model: Fiber Incident Console

## Conventions

- Local row identifiers follow the existing SQLite integer-key convention. GIS identifiers remain opaque strings supplied by the source.
- Store event times as UTC using the existing SQLite UTC-text convention; accept offset-bearing timestamps at the API boundary and display in `America/Chicago`.
- Store fiber lengths in meters as source-measured numeric values. A missing measurement is `null`, never an inferred geometry length. For `sdm_Cable`, `meters` is authoritative; a source value of zero or null maps to unknown (`null`). Do not use `Mileage`, `Kilometers`, or geometry-derived `Shape__Length` for restoration calculations.
- Store line and point snapshots as validated RFC 7946 GeoJSON with 2D WGS 84 longitude/latitude coordinates.
- The supplied GIS layers use source WKID 26915; map/query adapters convert geometries to and from WGS 84 as needed for the normalized IFC GeoJSON contract.
- Network Order/Circuit and GIS values needed by an incident are copied into incident-owned snapshots. Historical incidents do not depend on mutable directory rows or a live GIS response.
- Production GIS geometry, credentials, and sample databases are not committed to the repository.

## Entities

### FiberIncident — `fiber_incidents`

The lifecycle root for an outage response.

| Field | Meaning / rule |
|---|---|
| `id` | Local incident identifier. |
| `status` | `ACTIVE` or `CLOSED`; a new saved incident is active. |
| `started_at_utc` | Required operator-supplied incident start time, normalized from an explicit timezone offset. |
| `a_location`, `z_location` | Required original endpoint descriptions, each at most 255 characters. |
| `start_splice_id`, `end_splice_id` | Required original stable GIS splice identifiers, each at most 128 characters; retained as entered at incident creation when later damage sections are added. |
| `on_site_contact_name` | Required contact name, at most 128 characters. |
| `on_site_contact_phone`, `on_site_contact_email` | Optional contact snapshot; phone at most 64 characters, email at most 254 characters and a single address. At least one contact method is required. |
| `route_state` | State of the initial A/Z route: `READY`, `PENDING`, `STALE`, or `UNAVAILABLE`. A source-confirmed invalid/ambiguous path is rejected rather than saved as a confirmed route. |
| `route_retrieved_at_utc`, `route_source_revision` | Provenance for the initial route snapshot, when available. Additional route provenance is stored on `IncidentRouteSnapshot`. |
| `closure_reason` | Optional free text, at most 2,000 characters; required when any affected GIS span remains unrestored at closure. Included in the final brief/history. |
| `closure_brief`, `closure_brief_generated_at_utc` | Factual close-out text (maximum 20,000 characters) and generation time. The brief is derived from saved incident facts, closure reason, and timeline entries. |
| `created_at_utc`, `created_by`, `updated_at_utc`, `closed_at_utc`, `closed_by` | Lifecycle and actor metadata. `closed_at_utc`/`closed_by` are absent while active and set on closure. |

### IncidentCircuitSnapshot — `fiber_incident_circuits`

One record for each Network Order/Circuit associated with an incident.

| Field | Meaning / rule |
|---|---|
| `id`, `incident_id` | Local snapshot identifier and owning incident. |
| `source_directory_id` | Optional original reference-directory row ID; not a cascading foreign key. |
| `circuit_network_order_id` | Required displayed circuit/network-order identifier. |
| `company`, `a_location`, `z_location` | Required source labels copied into the incident snapshot. |
| `display_order` | Stable presentation order. |

Snapshots remain readable after an administrator replaces or removes directory records.

### IncidentSection — `fiber_incident_sections`

One incident-specific snapshot and restoration state per unique GIS span. The spec's user-visible affected section is a connected range between two splice points; its route geometry is captured by an `IncidentRouteSnapshot`, and its repair event stores the chosen endpoint pair. A range may update several `IncidentSection` span rows together. The initial route query creates a damaged row for each source span. Additional connected GIS routes can add source-confirmed span rows while active without changing the incident's original A/Z endpoints.

| Field | Meaning / rule |
|---|---|
| `id`, `incident_id` | Local section identifier and owning incident. |
| `gis_span_id` | Stable source span identifier. Unique with `incident_id`; the same physical span may have independent state in different incidents. |
| `name` | Required source span name, at most 255 characters. |
| `from_node_id`, `to_node_id` | Stable source endpoint IDs, each at most 128 characters. |
| `geometry_geojson` | Required validated LineString/MultiLineString snapshot for map and KMZ. |
| `measured_length_m` | Nullable source-measured, finite, nonnegative length in meters. |
| `restoration_state` | `DAMAGED` or `RESTORED`; restoration is incident-specific. A splice-to-splice restoration action updates every constituent span row together. |
| `restored_at_utc`, `restored_by` | Set when an operator marks the section restored. |
| `source_revision` | GIS revision associated with the geometry/length snapshot, when available. |

Unique index: `(incident_id, gis_span_id)`. A restored section remains in the active incident snapshot until closure.

### IncidentRouteSnapshot — `fiber_incident_routes`

One GIS-confirmed route query associated with an incident. The initial query uses the incident's original A/Z splice points; an additional route can be added when it connects to the incident's existing GIS topology.

| Field | Meaning / rule |
|---|---|
| `id`, `incident_id` | Local route identifier and owning incident. |
| `kind` | `INITIAL` or `ADDITIONAL`. |
| `start_splice_id`, `end_splice_id` | Required stable endpoints for this route query, each at most 128 characters. |
| `route_state` | `READY`, `PENDING`, `STALE`, or `UNAVAILABLE`. |
| `retrieved_at_utc`, `source_revision` | GIS provenance for this route snapshot, when available. |
| `source_link_id`, `source_link_name_snapshot` | Optional GIS link used for the query and its display-name snapshot; no cascading delete from settings. |
| `total_measured_length_m` | Nullable source-measured length for this route. |

The incident's original A/Z fields do not change when an additional route is recorded.

### GIS Link Settings — `system_config`

The Application Settings editor stores a JSON collection of GIS endpoint links plus one shared login-credential payload on the existing `SystemConfig` record. Each link's `schema` is a source-to-IFC field mapping object using the keys defined in `contracts/fiber-incidents.md`; actual feature values are retrieved at runtime and are not assumed by configuration.

| Field | Meaning / rule |
|---|---|
| `gis_links_json` | Nullable JSON array of link definitions. Each entry has a stable `id`, display `name`, and an `endpoint_url` (at most 2,048 characters, no embedded credentials) that MUST match one of the two approved HTTPS `gis.aecc.com` FeatureServer layer URLs in `contracts/fiber-incidents.md`. The entry also has its own parseable source-to-IFC `schema` mapping object. A valid saved link is enabled automatically; there is no independently stored enable/disable flag. The full value is at most 1,000,000 characters. |
| `gis_credential_json` | Nullable shared GIS login-credential payload for all configured links, at most 8,192 characters; stored separately from `gis_links_json`, write-only, and never returned in ordinary settings reads or logs. The exact token authority and credential-exchange format are external owner-confirmation dependencies. |
| `updated_at_utc`, `updated_by` | Settings update metadata. |

Settings reads return the link definitions, derived `is_enabled` state, read-only sanitized link status, and shared `credential_configured` status, not `gis_credential_json`. Omitted credential input retains the existing shared value; explicit clear removes it. A malformed link/schema update is rejected atomically without replacing the last valid settings. Settings reads and writes never probe GIS.

Per-link health is transient API-process state, not part of `system_config` or incident history. Status is one of `NOT_VERIFIED`, `AVAILABLE`, `UNAVAILABLE`, `AUTHENTICATION_FAILED`, `INVALID_CONFIGURATION`, `UNSUPPORTED_QUERY`, or `OVER_LIMIT`. A valid configured link starts at `NOT_VERIFIED`; the provider updates its sanitized status after a permitted GIS request. Status resets to `NOT_VERIFIED` after API restart. No live request is made until the GIS owner confirms the login/token flow; the settings UI has no per-link enable/disable control.

**GIS Link Configuration** is the logical object represented by one item in `gis_links_json`; it is not a separate table. The two initial links are `sdm_SplicePoint` at FeatureServer layer 3 and `sdm_Cable` at layer 0. Each has its own source-to-IFC mapping and both use the same separately stored login-credential payload.

### IncidentRouteSpan — `fiber_incident_route_spans`

Ordered membership linking a route snapshot to the incident-owned span snapshot records.

| Field | Meaning / rule |
|---|---|
| `route_snapshot_id`, `incident_section_id` | Route-to-span-snapshot relationship. |
| `sequence` | Positive order of the span in this particular route snapshot. The same span may appear in more than one route snapshot, but its restoration state is shared by the incident. |

Unique indexes: `(route_snapshot_id, incident_section_id)` and `(route_snapshot_id, sequence)`.

### IncidentRoutePoint — `fiber_incident_route_points`

Stores the route's splice points and handholes as snapshots.

| Field | Meaning / rule |
|---|---|
| `id`, `route_snapshot_id`, `incident_id` | Local point snapshot identifier, owning route snapshot, and owning incident. |
| `gis_feature_id` | Required stable GIS point identifier, at most 128 characters. |
| `kind` | `SPLICE_POINT` or `HANDHOLE`. |
| `name` | Required display name, at most 255 characters. |
| `on_span_id` | Optional stable span identifier, at most 128 characters. |
| `sequence` | Positive route order when supplied by GIS. |
| `geometry_geojson` | Required valid 2D Point geometry with finite WGS 84 longitude/latitude coordinates. |
| `source_revision` | GIS revision associated with the point snapshot, when available. |

This supports map selection, detail views, and KMZ export without querying GIS again.

### IncidentCrewIdentity — `fiber_incident_crew_identities`

A stable, feature-owned identity that can be selected or created inline in the incident workflow. It is not automatically linked to Resource Allocation personnel or equipment.

| Field | Meaning / rule |
|---|---|
| `id` | Stable local crew identity used to detect assignment conflicts. |
| `crew_type` | `AECC` or `CONTRACTOR`. |
| `company_name` | Required for contractors, at most 128 characters; AECC is the explicit internal affiliation. |
| `crew_name` | Required display name, at most 128 characters. |
| `lead_name` | Optional lead name, at most 128 characters. |
| `email`, `phone` | Optional contact details; email at most 254 characters and a single address, phone at most 64 characters. |
| `created_at_utc`, `created_by`, `updated_at_utc` | Identity creation/update metadata. |

### IncidentCrewAssignment — `fiber_incident_crews`

An incident-specific assignment and response timeline that references a stable crew identity and snapshots its displayed contact values.

| Field | Meaning / rule |
|---|---|
| `id`, `incident_id` | Local assignment identifier and owning incident. |
| `crew_identity_id` | Required reference to the stable incident crew identity. |
| `crew_type`, `company_name`, `crew_name` | Immutable assignment-time snapshots of affiliation and display names. |
| `lead_name` | Optional lead name, at most 128 characters. |
| `email`, `phone` | Optional contact snapshot; email at most 254 characters and a single address, phone at most 64 characters. |
| `dispatched_at_utc`, `on_site_at_utc`, `work_started_at_utc`, `work_completed_at_utc` | Optional response milestones, recorded as entered and displayed in Central time. |
| `created_at_utc`, `created_by` | Assignment audit metadata. |

An active `crew_identity_id` may appear on only one active incident. Enforce this transactionally; a completed assignment or closed incident no longer blocks reuse. The dashboard counts a crew as deployed only when it has a dispatch time and no completion time and its incident remains active.

### IncidentTimelineEntry — `fiber_incident_timeline`

Append-only operator note or lifecycle event.

| Field | Meaning / rule |
|---|---|
| `id`, `incident_id` | Local entry identifier and owning incident. |
| `event_type` | `INCIDENT_CREATED`, `CREW_MILESTONE`, `SECTION_ADDED`, `SECTION_RESTORED`, `OPERATOR_NOTE`, `COMMUNICATION_OUTCOME`, `INCIDENT_CLOSED`, or `ARTIFACT_OUTCOME`. |
| `body` | Optional explanatory text; operator notes are non-empty and at most 20,000 characters. |
| `event_at_utc`, `recorded_at_utc` | When the event occurred and when IFC recorded it. |
| `actor_user_id`, `actor_display_name` | Actor reference plus display-name snapshot; generated events may have no user ID. |
| `crew_assignment_id`, `section_id`, `communication_id`, `route_snapshot_id` | Optional related-record identifiers. |
| `range_start_splice_id`, `range_end_splice_id` | Optional splice IDs for a range-based restoration event; each is at most 128 characters and must identify endpoints on the referenced route snapshot. |

Timeline entries include creation, crew milestones, section changes, operator text updates, email outcomes, closure, and artifact results. Corrected timestamps or text are represented by a new entry rather than deleting the original.

Text updates are bounded to 20,000 characters. Contact details and recipient lists are not copied into global audit-event details.

### IncidentCommunication and IncidentCommunicationDelivery — `fiber_incident_communications`, `fiber_incident_communication_deliveries`

`IncidentCommunication` stores one editable draft/batch.

| Field | Meaning / rule |
|---|---|
| `id`, `incident_id` | Local communication identifier and owning incident. |
| `created_by`, `created_at_utc`, `updated_at_utc` | Draft ownership and timestamps. |
| `subject`, `body` | Editable message snapshot; the send request uses the existing Operational Email 200,000-character request bound. |
| `recipient_snapshot_json` | Full reviewed recipients and any company association; no separate recipient-count cap, within the request bound. |
| `state` | `DRAFT`, `SENDING`, `SENT`, `PARTIAL`, or `FAILED`. |

`IncidentCommunicationDelivery` stores one company-scoped send result per delivery group.

| Field | Meaning / rule |
|---|---|
| `id`, `communication_id` | Local delivery identifier and owning communication. |
| `company`, `recipient_snapshot_json` | Company grouping and exact recipients used for this delivery. |
| `operational_email_id`, `delivery_id` | Linked Operational Email message and delivery-history identifiers. |
| `status` | `PENDING`, `SENT`, or `FAILED`; the parent communication aggregates multiple groups to `SENT`, `PARTIAL`, or `FAILED`. |
| `sent_at_utc`, `failure_detail` | Outcome timestamp and sanitized failure detail. |

Email is sent through the existing Operational Email sender/history path. A failed or partial delivery leaves the draft and successful/failed group outcomes available for retry; repeated retries create new delivery history rather than overwriting prior attempts.

### IncidentArtifact — `fiber_incident_artifacts`

The closure KMZ artifact and its state.

| Field | Meaning / rule |
|---|---|
| `id`, `incident_id` | Local artifact identifier and owning incident. |
| `type` | `KMZ`. |
| `status` | `READY`, `UNAVAILABLE`, or `FAILED`. |
| `media_type`, `filename` | Download metadata for the artifact. |
| `content_bytes` | KMZ bytes built from the incident's saved route/section snapshots; maximum 20 MiB. An explicit retry may fetch only the missing route geometry from the currently verified GIS using the stored route endpoints; the successful KMZ preserves that returned snapshot. |
| `byte_count`, `sha256` | Integrity metadata for the stored content. |
| `generated_at_utc`, `source_revision` | Generation time and GIS revision used. |

A failed, unavailable, or oversized artifact does not roll back closure; the state remains visible and may be retried. Retry uses saved geometry where available. If geometry was missing at closure, it may query the currently verified GIS using saved route endpoints and the authoritative trace, then record the returned source revision and generation time with the KMZ. It MUST NOT overwrite route snapshots or change the closed incident's restoration state or lifecycle. Incomplete/over-limit output is never committed as a ready artifact.

## Relationships

```text
FiberIncident
  ├── 1..n IncidentRouteSnapshot
  │      ├── 1..n IncidentRouteSpan ──> IncidentSection (unique incident/GIS span state)
  │      └── 0..n IncidentRoutePoint
  ├── 0..n IncidentCircuitSnapshot
  ├── 0..n IncidentCrewAssignment ──> IncidentCrewIdentity
  ├── 0..n IncidentTimelineEntry
  ├── 0..n IncidentCommunication
  │      └── 0..n IncidentCommunicationDelivery
  └── 0..n IncidentArtifact

SystemConfig.gis_links_json
  └── 0..n IncidentRouteSnapshot (source link reference is non-cascading)

SystemConfig.gis_credential_json
  └── shared by all configured GIS link entries
```

No routine delete operation is defined. Reference-directory replacement and GIS changes do not cascade into incident snapshots or closed history.

## Validation and invariants

- Start/end splice IDs and A/Z locations are required. If GIS/authentication/trace is unavailable or not verified, create the incident with `route_state=PENDING`; if the authoritative GIS trace/relationship confirms invalid endpoints, disconnected endpoints, or an ambiguous route, reject the form and preserve user-entered values for correction.
- An additional route snapshot must have a unique connected path and share at least one splice point or GIS span with the incident's existing topology. It is stored as `ADDITIONAL`; the original incident A/Z endpoints remain unchanged.
- Each GIS link has its own source-to-IFC schema mapping and endpoint, while every link uses the single shared GIS login-credential set. V1 accepts only the two approved HTTPS layer URLs; reject other hosts/paths, embedded credentials, query/fragment components, and IP-literal hosts. Disable automatic redirects and reject 3xx. Any owner-approved token/trace destination must be explicitly allowlisted before live use. JSON syntax/endpoint/mapping validation occurs before activation, credentials are write-only, and a failed link does not overwrite its last valid configuration or suppress unrelated links. The expected token exchange must be confirmed by the GIS owner; no unconfirmed or unauthenticated live call is made.
- Valid configured GIS links are enabled automatically, but live requests remain blocked until the GIS owner confirms the token exchange. Settings reads/writes do not make outbound requests; status is read-only, sanitized, process-local, and starts `NOT_VERIFIED` after API restart.
- Each layer mapping identifies the source fields required to normalize feature IDs, names, point kinds, span IDs, and measured length. For `sdm_Cable`, map `meters`; zero/null maps to unknown. Convert source WKID 26915 geometry into validated RFC 7946 WGS 84 coordinates. The layer's advertised 2,000-record page limit is honored with supported pagination; the aggregate response remains subject to the 10-second, 20 MiB, and 5,000-feature caps.
- A successful route must use GIS-provided start/end splice IDs and an authoritative GIS trace/relationship result with unique stable IDs, ordered spans, endpoint connectivity, finite in-range coordinates, and line geometries containing at least two positions. Coordinate proximity alone never establishes connectivity. If the owner-provided trace/relationship operation is unavailable or cannot confirm the route, retain a pending/unavailable route rather than inferring one.
- A restoration action names a route snapshot and any two splice points in route order; every linked span between the endpoints changes state atomically. Invalid, disconnected, or out-of-order endpoints change no span rows. The timeline stores the route snapshot and both splice IDs.
- GIS route and viewport-layer responses have a 10-second timeout, 20 MiB maximum body, and 5,000-feature limit. Exceeding any bound rejects the route snapshot or layer response as incomplete; do not render partial data as confirmed.
- Affected GIS span rows transition from `DAMAGED` to `RESTORED`; an operator selects any two splice points in a route snapshot to restore the connected range between them, possibly updating multiple span rows in one transaction. Restoration records both endpoint IDs, event time, and actor. A closure with outstanding damage requires explicit confirmation and a non-empty closure reason of at most 2,000 characters; the reason and unresolved spans are preserved in history.
- Dispatch, on-site, work-start, and work-completion timestamps must be nondecreasing when provided. An incomplete milestone sequence is allowed; the system never invents missing times. A stable crew identity ID can have only one assignment on an active incident at a time.
- Length-weighted restoration is `sum(restored measured section lengths) / sum(all measured affected section lengths)`. For `sdm_Cable`, source `meters` values of zero or null are unknown and become `measured_length_m=null`; display valid measured meters as miles/kilometers without substituting `Mileage`, `Kilometers`, or geometry-derived `Shape__Length`. If any affected length is unknown, mark the result incomplete and do not present a complete percentage. The active-board total counts each unique GIS span once across active incidents and includes restored sections until closure. Conflicting known lengths for a shared span make the aggregate incomplete.
- Closing an incident removes it from active totals and overlays but preserves its timeline, crew/contact snapshots, circuit snapshots, unresolved work, brief, email outcomes, and artifact state.
- A KMZ retry is allowed only for a closed incident whose artifact is `UNAVAILABLE` or `FAILED`. Use saved geometry when present; otherwise, query the currently verified GIS using the stored route endpoints and authoritative trace, and build a complete artifact from that result. Record the artifact generation time/source revision without overwriting incident route snapshots or changing closed lifecycle/restoration state. Never save a partial KMZ as `READY`.
- A communication is company-scoped when selected circuits have different companies. Each message contains only the circuit details permitted for that recipient group; unlinked/manual recipients receive no circuit-bearing details unless the operator explicitly associates them with that company.
- Every mutation writes its incident timeline event and corresponding non-sensitive global audit event in the same transaction. The global audit stores actor, incident ID, event type, and outcome, not contact values, recipient addresses, or message bodies.
- EF Core changes are forward-only migrations; update `NocIfcDbContext`, entity configuration, migration, and snapshot. Do not edit the baseline migration or `alembic_20261125_0025.schema`.
