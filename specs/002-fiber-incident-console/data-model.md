# Data Model: Fiber Incident Console

## Conventions

- Local row identifiers follow the existing SQLite integer-key convention. Network/source identifiers remain opaque strings supplied by SQL table mappings.
- Store event times as UTC using the existing SQLite UTC-text convention; accept offset-bearing timestamps at the API boundary and display in `America/Chicago`.
- Store fiber lengths in meters as source-measured numeric values. A missing measurement is `null`, never an inferred geometry length. The cable table's configured measured-length column is authoritative; a source value of zero or null maps to unknown (`null`).
- Store line and point snapshots as validated RFC 7946 GeoJSON with 2D WGS 84 longitude/latitude coordinates.
- Each table mapping records the source WKID; map/query adapters convert configured geometries to and from WGS 84 as needed for the normalized IFC GeoJSON contract.
- Network Order/Circuit and SQL-source values needed by an incident are copied into incident-owned snapshots. Historical incidents do not depend on mutable directory rows or a live database response.
- Production SQL credentials, table rows, geometry, and sample databases are not committed to the repository.

## Entities

### FiberIncident — `fiber_incidents`

The lifecycle root for an outage response.

| Field | Meaning / rule |
|---|---|
| `id` | Local incident identifier. |
| `status` | `ACTIVE` or `CLOSED`; a new saved incident is active. |
| `started_at_utc` | Required operator-supplied incident start time, normalized from an explicit timezone offset. |
| `a_location`, `z_location` | Required original endpoint descriptions, each at most 255 characters. |
| `start_splice_id`, `end_splice_id` | Required original stable source splice identifiers, each at most 128 characters; retained as entered at incident creation when later damage sections are added. |
| `on_site_contact_name` | Required contact name, at most 128 characters. |
| `on_site_contact_phone`, `on_site_contact_email` | Optional contact snapshot; phone at most 64 characters, email at most 254 characters and a single address. At least one contact method is required. |
| `route_state` | State of the initial A/Z route: `READY`, `PENDING`, `STALE`, or `UNAVAILABLE`. A source-confirmed invalid/ambiguous path is rejected rather than saved as a confirmed route. |
| `route_retrieved_at_utc`, `route_source_revision` | Provenance for the initial route snapshot, when available. Additional route provenance is stored on `IncidentRouteSnapshot`. |
| `closure_reason` | Optional free text, at most 2,000 characters; required when any affected source span remains unrestored at closure. Included in the final brief/history. |
| `closure_brief`, `closure_brief_generated_at_utc` | Factual close-out text (maximum 20,000 characters) and generation time. The brief is derived from saved incident facts, closure reason, and timeline entries. |
| `ai_brief`, `ai_brief_generated_at_utc` | Latest successfully generated AI narrative and generation time. Stored separately from the factual close-out, generated asynchronously after a successful close, and readable from history. Failed or empty generation leaves the previous saved AI brief unchanged. |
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

One incident-specific snapshot and restoration state per unique source span. The spec's user-visible affected section is a connected range between two splice points; its route geometry is captured by an `IncidentRouteSnapshot`, and its repair event stores the chosen endpoint pair. A range may update several `IncidentSection` span rows together. The initial route query creates a damaged row for each source span. Additional connected source routes can add confirmed span rows while active without changing the incident's original A/Z endpoints.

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
| `source_revision` | Source revision associated with the geometry/length snapshot, when available. |

Unique index: `(incident_id, gis_span_id)`. A restored section remains in the active incident snapshot until closure.

### IncidentRouteSnapshot — `fiber_incident_routes`

One source-confirmed route query associated with an incident. The initial query uses the incident's original A/Z splice points; an additional route can be added when it connects to the incident's existing network topology.

| Field | Meaning / rule |
|---|---|
| `id`, `incident_id` | Local route identifier and owning incident. |
| `kind` | `INITIAL` or `ADDITIONAL`. |
| `start_splice_id`, `end_splice_id` | Required stable endpoints for this route query, each at most 128 characters. |
| `route_state` | `READY`, `PENDING`, `STALE`, or `UNAVAILABLE`. |
| `retrieved_at_utc`, `source_revision` | Source-data provenance for this route snapshot, when available. |
| `source_link_id`, `source_link_name_snapshot` | Optional configured source-table ID/name used for the query; no cascading delete from settings. |
| `total_measured_length_m` | Nullable source-measured length for this route. |

The incident's original A/Z fields do not change when an additional route is recorded.

### Fiber Network Database Settings — `system_config`

The Application Settings editor stores SQL Server connection details, a separately write-only password, and per-table point/cable mappings on the existing `SystemConfig` record. Table names are entered manually; the API discovers their columns from `INFORMATION_SCHEMA.COLUMNS` before the operator maps source columns to ICM roles. No row values are returned by setup metadata discovery.

| Field | Meaning / rule |
|---|---|
| `fiber_network_database_config_json` | Nullable JSON containing server name (used for TLS certificate validation), explicit IP, SQL Server instance, optional TCP port/catalog, and SQL username. No connection string or password is stored in this field. |
| `fiber_network_database_password` | Nullable write-only SQL password; never returned in ordinary settings reads, audit details, or logs. Password replacement is explicit; omission retains the current value and an explicit clear removes it. |
| `fiber_network_database_tables_json` | Nullable JSON array of up to ten manually entered schema/table mappings. Each table is classified as `point` or `cable` and contains `sourceWkid`, source-role column names, geometry mode, optional point-code mapping, and optional selected columns. |
| `updated_at_utc`, `updated_by` | Last Fiber Network Database or legacy GIS settings update metadata. |

Settings reads return connection details, table mappings, and a `password_configured` flag only. The optional catalog uses the SQL login's default database when blank. Table/schema identifiers are always passed as parameters to metadata queries; no arbitrary SQL text is accepted. `INFORMATION_SCHEMA.COLUMNS` results include column names, data types, nullability, and ordinal, never source rows.

The columns `gis_links_json` and `gis_credential_json` remain for compatibility with the earlier GIS settings feature but are no longer used by the current UI or runtime ICM source.

**Fiber Network Table Mapping** is the logical object represented by one item in `fiber_network_database_tables_json`; it is not a separate SQL table in the application database. Point mappings require a stable feature ID, display name, point kind, and either a spatial/WKT geometry column or latitude/longitude columns. Cable mappings require a stable feature/span ID, display name, measured-length column, from/to node IDs, and a spatial/WKT geometry column. Additional selected source columns are optional and independent per table.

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
| `gis_feature_id` | Required stable source point identifier, at most 128 characters (legacy column name retained). |
| `kind` | `SPLICE_POINT` or `HANDHOLE`. |
| `name` | Required display name, at most 255 characters. |
| `on_span_id` | Optional stable span identifier, at most 128 characters. |
| `sequence` | Positive route order when supplied by the configured source. |
| `geometry_geojson` | Required valid 2D Point geometry with finite WGS 84 longitude/latitude coordinates. |
| `source_revision` | Source revision associated with the point snapshot, when available. |

This supports map selection, detail views, and KMZ export without querying the source again.

### IncidentCompany — `fiber_incident_companies`

Reusable company configuration, separate from incident staffing.

| Field | Meaning / rule |
|---|---|
| `id` | Local company identifier. |
| `name` | Required trimmed display name, at most 128 characters; unique case-insensitively. |
| `created_at_utc`, `created_by`, `updated_at_utc`, `updated_by` | Configuration audit metadata. |

A company cannot be deleted while it has crew types. Renaming it changes current configuration but not incident snapshots.

### IncidentCrewType — `fiber_incident_crew_types`

A reusable name-only crew type belonging to one configured company. Lead contacts are incident-specific and are never shared through this directory.

| Field | Meaning / rule |
|---|---|
| `id` | Local crew-type identifier. |
| `company_id` | Required reference to `IncidentCompany`; deletion is restricted. |
| `name` | Required trimmed display name, at most 128 characters; unique case-insensitively within its company. |
| `created_at_utc`, `created_by`, `updated_at_utc`, `updated_by` | Configuration audit metadata. |

A crew type cannot be deleted while an incident group uses it. Migration `MoveCrewTypeContactsToIncidentGroups` copies each type's saved contact to every matching existing incident group, then removes the type-level contact columns. Contacts belonging to types with no incident group are discarded because they have no incident-specific destination.

### IncidentCrewGroup — `fiber_incident_crew_groups`

One counted staffing group for a configured crew type on one incident.

| Field | Meaning / rule |
|---|---|
| `id`, `incident_id` | Local group identifier and owning incident. |
| `crew_type_id` | Required reference to a configured crew type; deletion is restricted. Each incident has at most one group per crew type. |
| `company_name_snapshot`, `crew_type_name_snapshot` | Required company/type labels copied when the group is created; configuration edits never rewrite them. |
| `crew_count` | Integer from 1 to 500. |
| `lead_names_json` | Existing roster: one to 20 trimmed, unique names, each at most 128 characters. This list remains separate from the primary lead contact. |
| `lead_name` | Optional trimmed primary lead contact name, at most 128 characters; blank is stored as NULL. |
| `phone` | Optional trimmed and validated phone number, at most 64 characters. Each group must provide a valid phone or single email address. |
| `email` | Optional trimmed and validated single email address, at most 254 characters. Each group must provide a valid phone or single email address. |
| `dispatched_at_utc`, `on_site_at_utc`, `work_started_at_utc`, `work_completed_at_utc`, `released_at_utc` | Optional group-level milestones. IFC assigns the current server UTC time; clients do not supply timestamps. |
| `created_at_utc`, `created_by`, `updated_at_utc`, `updated_by` | Group audit metadata. |

Milestones are recorded in nondecreasing order. `RELEASED` is terminal, does not require `WORK_COMPLETED`, and stops the entire `crew_count` from counting as deployed or incomplete. A released group cannot be edited or receive further milestones.

The original `fiber_incident_crew_identities` and `fiber_incident_crews` tables remain in the EF migration history but are retired: current application reads and writes do not use them, and this feature does not migrate old individual crew records into counted groups.

### IncidentTimelineEntry — `fiber_incident_timeline`

Append-only operator note or lifecycle event.

| Field | Meaning / rule |
|---|---|
| `id`, `incident_id` | Local entry identifier and owning incident. |
| `event_type` | `INCIDENT_CREATED`, `CREW_MILESTONE`, `SECTION_ADDED`, `SECTION_RESTORED`, `OPERATOR_NOTE`, `COMMUNICATION_OUTCOME`, `INCIDENT_CLOSED`, or `ARTIFACT_OUTCOME`. |
| `body` | Optional explanatory text; operator notes are non-empty and at most 20,000 characters. |
| `event_at_utc`, `recorded_at_utc` | When the event occurred and when IFC recorded it. |
| `actor_user_id`, `actor_display_name` | Actor reference plus display-name snapshot; generated events may have no user ID. |
| `crew_assignment_id` | Legacy nullable column retained with the original timeline schema; current application paths do not populate or resolve it. |
| `section_id`, `communication_id`, `route_snapshot_id` | Optional related-record identifiers used by current events. |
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
| `content_bytes` | KMZ bytes built from the incident's saved route/section snapshots; maximum 20 MiB. An explicit retry may fetch only the missing route geometry from the currently configured and verified SQL source using the stored route endpoints; the successful KMZ preserves that returned snapshot. |
| `byte_count`, `sha256` | Integrity metadata for the stored content. |
| `generated_at_utc`, `source_revision` | Generation time and source revision used. |

A failed, unavailable, or oversized artifact does not roll back closure; the state remains visible and may be retried. Retry uses saved geometry where available. If geometry was missing at closure, it may query the configured SQL source using saved route endpoints and mapped topology, then record the returned source revision and generation time with the KMZ. It MUST NOT overwrite route snapshots or change the closed incident's restoration state or lifecycle. Incomplete/over-limit output is never committed as a ready artifact.

## Relationships

```text
FiberIncident
  ├── 1..n IncidentRouteSnapshot
  │      ├── 1..n IncidentRouteSpan ──> IncidentSection (unique incident/source span state)
  │      └── 0..n IncidentRoutePoint
  ├── 0..n IncidentCircuitSnapshot
  ├── 0..n IncidentCrewGroup ──> IncidentCrewType ──> IncidentCompany
  ├── 0..n IncidentTimelineEntry
  ├── 0..n IncidentCommunication
  │      └── 0..n IncidentCommunicationDelivery
  └── 0..n IncidentArtifact

SystemConfig.fiber_network_database_config_json
  ├── SystemConfig.fiber_network_database_password (write-only)
  └── SystemConfig.fiber_network_database_tables_json
         └── 0..n IncidentRouteSnapshot (source table reference is non-cascading)
```

No routine delete operation is defined. Reference-directory replacement and SQL source changes do not cascade into incident snapshots or closed history.

## Validation and invariants

- Start/end splice IDs and A/Z locations are required. If the SQL connection, table mapping, geometry, or topology is unavailable or unverified, create the incident with `route_state=PENDING`; if configured source data confirms invalid endpoints, disconnected endpoints, or an ambiguous route, reject the form and preserve user-entered values for correction.
- A route is the shortest connected path by source-geometry length; it is rejected as ambiguous when another path is within 10% of that length (for example, opposite points on a balanced ring). An additional route snapshot must meet the same rule and share at least one splice point or source span with the incident's existing topology. It is stored as `ADDITIONAL`; the original incident A/Z endpoints remain unchanged.
- The SQL Server connection is configured separately from the application's SQLite database. Require SQL Authentication, validated TLS, and an operator-provisioned read-only login. The UI accepts server name, explicit IP, instance or optional TCP port, optional catalog, username, and write-only password; no arbitrary connection string is accepted. The configured IP must be a unicast address and cannot be loopback or link-local.
- During setup, `Test Connection` issues only `SELECT 1`; `Discover Columns` issues a parameterized `SELECT TOP (501)` from `INFORMATION_SCHEMA.COLUMNS`. No source rows are returned by discovery. Table/schema names are query parameters; connection testing and metadata discovery expose no insert/update/delete/DDL methods.
- Each point/cable table has its own role map. Point data needs a stable ID, display name, point kind, and spatial/WKT geometry or latitude/longitude columns. Cable data needs stable feature/span IDs, display name, measured length, from/to node IDs, and a spatial/WKT geometry column. Point source codes are mapped explicitly to `SPLICE_POINT`/`HANDHOLE`; no values are inferred.
- A successful route must consist of unique stable spans, ordered from the requested start node to end node, with endpoint connectivity and finite in-range coordinates. Coordinate proximity alone never establishes connectivity. Until the actual SQL schema and spatial/topology semantics are verified, retain a pending/unavailable route rather than inferring one.
- A restoration action names a route snapshot and any two splice points in route order; every linked span between the endpoints changes state atomically. Invalid, disconnected, or out-of-order endpoints change no span rows. The timeline stores the route snapshot and both splice IDs.
- Future SQL route and viewport-layer responses have a 10-second timeout, 20 MiB maximum body, and 5,000-feature limit. Exceeding any bound rejects the route snapshot or layer response as incomplete; do not render partial data as confirmed.
- Affected source span rows transition from `DAMAGED` to `RESTORED`; an operator selects any two splice points in a route snapshot to restore the connected range between them, possibly updating multiple span rows in one transaction. Restoration records both endpoint IDs, event time, and actor. A closure with outstanding damage requires explicit confirmation and a non-empty closure reason of at most 2,000 characters; the reason and unresolved spans are preserved in history.
- Each incident has at most one group per crew type. Group counts are 1–500; `lead_names_json` contains 1–20 unique non-empty roster names of at most 128 characters. Every crew group independently stores an optional primary lead name and requires a valid phone or single email address; company/type configuration stores names only.
- Dispatch, on-site, work-start, work-completion, and release milestones are assigned the server's current UTC time and must remain nondecreasing. Milestones may be skipped. `RELEASED` is terminal and does not require `WORK_COMPLETED`; released groups are excluded from deployed and incomplete counts and cannot be changed afterwards.
- Length-weighted restoration is `sum(restored measured section lengths) / sum(all measured affected section lengths)`. The configured cable measured-length column supplies source length; zero/null values are unknown and become `measured_length_m=null`. If any affected length is unknown, mark the result incomplete and do not present a complete percentage. The active-board total counts each unique source span once across active incidents and includes restored sections until closure. Conflicting known lengths for a shared span make the aggregate incomplete.
- Closing an incident removes it from active totals and overlays but preserves its timeline, crew/contact snapshots, circuit snapshots, unresolved work, brief, email outcomes, and artifact state.
- A KMZ retry is allowed only for a closed incident whose artifact is `UNAVAILABLE` or `FAILED`. Use saved geometry when present; otherwise, query the currently verified SQL source using the stored route endpoints and topology, and build a complete artifact from that result. Record the artifact generation time/source revision without overwriting incident route snapshots or changing closed lifecycle/restoration state. Never save a partial KMZ as `READY`.
- A communication is company-scoped when selected circuits have different companies. Each message contains only the circuit details permitted for that recipient group; unlinked/manual recipients receive no circuit-bearing details unless the operator explicitly associates them with that company.
- Every mutation writes its incident timeline event and corresponding non-sensitive global audit event in the same transaction. The global audit stores actor, incident ID, event type, and outcome, not contact values, recipient addresses, or message bodies.
- EF Core changes are forward-only migrations; update `NocIfcDbContext`, entity configuration, migration, and snapshot. Do not edit the baseline migration or `alembic_20261125_0025.schema`.
