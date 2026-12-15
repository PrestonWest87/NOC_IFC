# Feature Specification: Fiber Incident Console

**Feature Branch**: `002-fiber-incident-console`

**Created**: 2026-12-11

**Status**: Draft

**Input**: User description: "A fiber incident management console with an active-incident dashboard and map, crew and restoration tracking, affected-party email updates, and closed-incident history."

## Clarifications

### Session 2026-12-11

- Q: Should restoration be tracked for entire GIS spans, measured portions within a span, or both? → A: Track restoration for the connected route segment between any two selected splice points; the segment may include multiple GIS spans and is not limited to one entire span.
- Q: Can operators add a damaged splice-to-splice section outside the incident’s original start-to-end route? → A: Yes, when the new section is along or attached to the same fiber route/span; add it to the same incident and keep the original A/Z endpoints.
- Q: What contact details must an incident’s on-site contact include? → A: Require a name and at least one contact method: phone or email.
- Q: May an operator close an incident while affected sections remain unrestored? → A: Yes, after explicit confirmation and a written closure reason; preserve the unresolved sections and reason in history.
- Q: Should the console use a stable crew identity record to prevent duplicate assignments, or treat normalized crew type/company/name as the crew’s identity? → A: Use a stable crew identity that operators select or create inline.
- Q: Should each link’s JSON map the ArcGIS fields you provided, such as GlobalID and Span_ID, into IFC’s normalized route, span, and point fields? → A: Use the supplied per-link ArcGIS field metadata as the mapping source; query actual feature records and values at runtime.
- Q: How should IFC determine the ordered cable spans connecting two selected splice points when the supplied sdm_Cable fields do not include explicit from/to splice IDs? → A: Use GIS-provided start/end splice points and an authoritative GIS trace or relationship returning ordered spans; never infer connectivity from coordinate proximity.
- Q: Which sdm_Cable attribute should IFC use as the source-measured length for damage totals and restoration progress? → A: Use `meters`; treat zero as unknown and convert valid meter values to miles and kilometers for display.
- Q: Which authentication method should IFC use for the shared GIS credential when querying the two ArcGIS layers? → A: Exchange the login credentials configured in Application Settings for GIS access tokens; the GIS owner must confirm the exact exchange flow before live requests are enabled.
- Q: Should a valid GIS link be active whenever it is configured, or should a settings manager be able to pause it independently? → A: Valid configured links are enabled automatically; per-link status is read-only with no separate enable/disable control, and live requests wait for the GIS owner to confirm authentication.

## User Scenarios & Testing *(mandatory)*

### User Story 1 - Open a fiber incident and locate its route (Priority: P1)

As a NOC operator, I can record a new fiber incident with its start time, A/Z locations, starting and ending splice points, on-site contact, and any crews initially assigned, so responders share a clear starting record and see the affected network path.

**Why this priority**: Incident response needs a trusted incident record and affected route before crews can coordinate restoration.

**Independent Test**: With a GIS fixture containing a connected route, create one incident and verify its saved details, GIS route, and active map highlight.

**Acceptance Scenarios**:

1. **Given** a user authorized to create incidents and valid connected splice points supplied by GIS, **When** they select the top-right Add Incident button, complete the dialog with an on-site contact name and phone or email, and save, **Then** the incident appears as active with the entered start time, A/Z locations, GIS splice points, on-site contact, and initial crew assignments, and its GIS-confirmed affected route is highlighted red.
2. **Given** the GIS source is temporarily unavailable, **When** the user saves an otherwise valid incident, **Then** the incident and its updates are retained, its route is marked as pending or unavailable, and the console does not draw an invented path.
3. **Given** the GIS source confirms that a selected splice point does not exist or the endpoints are not connected, **When** the user attempts to save, **Then** the form identifies the invalid route and retains the entered values for correction.
4. **Given** a user can view incidents but lacks incident-creation permission, **When** they attempt to create an incident, **Then** the incident is not created and the user is told they lack permission.

---

### User Story 2 - Monitor active incidents and affected fiber (Priority: P1)

As a NOC operator, I can see the response load and current restoration state across active incidents, then open a specific incident from either its rotating summary or map path.

**Why this priority**: The console is an operating picture for prioritizing concurrent fiber incidents and seeing restoration progress at a glance.

**Independent Test**: Load multiple active incidents with different crew counts and span states, then verify the totals, rotating incident details, map colors, and incident selection.

**Acceptance Scenarios**:

1. **Given** active incidents with AECC and contractor crews and measured damaged spans, **When** an operator views the console, **Then** the top bar shows deployed crew totals by type and total damaged fiber in miles and kilometers, and the incident summary shows active duration, deployed crews, damaged length, and restoration percentage for each incident.
2. **Given** more than one active incident, **When** the rotating summary is running, **Then** it changes incidents every 10 seconds, and an operator can select an incident directly to see its breakdown.
3. **Given** an incident has unrepaired and restored sections, **When** the map is displayed, **Then** unrepaired sections are red and restored sections are yellow; when every affected section is restored, the incident route is green.
4. **Given** two active incidents share or overlap a fiber span, **When** one incident is closed, **Then** only that incident's highlight is removed and the other incident remains visible and selectable.
5. **Given** the fiber network layer is displayed, **When** an operator views the map, **Then** it contains no roadway layer, its base appearance is distinct from incident status colors, and incident overlays remain visible when the base appearance changes.
6. **Given** an operator selects an incident or affected span from the map, **When** its breakdown opens, **Then** the operator can review the A/Z locations, splice points, span names, handholes, associated circuits, crews, restoration state, and timeline.

---

### User Story 3 - Coordinate crews and record restoration (Priority: P2)

As an incident coordinator, I can select or create an AECC or contractor crew identity, record its response milestones, identify damaged spans, mark repairs complete, and keep a chronological record of decisions and progress.

**Why this priority**: Reliable crew timing and span-level repair status make the board's totals and restoration progress useful for field coordination.

**Independent Test**: On an active incident, add one crew of each type, enter dispatch/on-site/work/completion times, add affected spans, restore a splice-to-splice range, and verify the timeline and length-based progress.

**Acceptance Scenarios**:

1. **Given** an active incident, **When** an authorized operator selects an existing crew identity or creates one inline in the management panel, **Then** the incident records its AECC/contractor affiliation, crew/company names, available contact details, and dispatch, on-site, work-start, and work-completion times as they are entered.
2. **Given** an active incident with several affected spans, **When** an operator marks the route segment between two splice points as restored, **Then** every GIS span in that connected segment is updated together, the timeline records both splice-point endpoints, and the incident percentage is recalculated by restored fiber length rather than span count.
3. **Given** an incident is in progress, **When** an operator adds a text update, **Then** the update appears in chronological order with its author and time and remains part of the incident record.
4. **Given** crew and incident events have been recorded, **When** an operator reviews them, **Then** event times appear in America/Chicago time and miles and kilometers agree for the same measured lengths.
5. **Given** an affected section has no usable length, **When** an operator reviews restoration progress, **Then** the missing measurement is identified and no complete restoration percentage is shown.
6. **Given** a crew is still deployed to another active incident, **When** an operator attempts to assign that crew to a second incident, **Then** the second assignment is refused and the current assignment is identified.
7. **Given** an active incident and newly discovered damage along or attached to its existing GIS route/span, **When** an operator adds a GIS-confirmed section using its splice-point endpoints, **Then** it is attached to the same incident, its unique spans contribute to the active damage totals/map/history, and the original A/Z endpoints remain unchanged.

---

### User Story 4 - Prepare and send affected-party updates (Priority: P2)

As an incident coordinator, I can generate a concise incident summary, review recipients associated with affected network orders or circuits, and send an update without retyping the incident facts.

**Why this priority**: Timely, accurate updates reduce manual communication work and keep affected parties informed as restoration changes.

**Independent Test**: Link an active incident to a network order/circuit with configured Fiber contacts, generate an update, review the suggested recipients, and verify the delivery outcome is retained against the incident.

**Acceptance Scenarios**:

1. **Given** an active incident with saved details and timeline entries, **When** an authorized operator generates a summary, **Then** the console creates an editable draft from the recorded facts, affected spans, crew status, and restoration progress.
2. **Given** an incident is linked to network orders or circuit IDs with configured contacts, **When** the operator prepares an email update, **Then** the associated contacts are suggested and the full recipient list and message are shown for review before sending.
3. **Given** no configured contacts match or email delivery fails, **When** the operator attempts an update, **Then** the incident remains intact, the failure is clearly reported and recorded, and the operator can correct recipients or retry without losing the draft.

---

### User Story 5 - Configure GIS links (Priority: P2)

As an authorized application settings manager, I can paste a JSON configuration listing GIS endpoint links and each link's source-to-IFC field mapping, then set the shared GIS credentials once, so the incident console can interpret query results from each source correctly.

**Why this priority**: Live incident maps and route lookups depend on mapping each GIS endpoint's response to the fiber data the console needs.

**Independent Test**: Configure the two supplied GIS links with different source-field mappings and one shared credential set, verify runtime query fixtures from each layer map to the normalized IFC fields, then verify invalid JSON is rejected without replacing the last valid configuration and the shared credential is not returned in reads.

**Acceptance Scenarios**:

1. **Given** a user with `Action: Manage Application Settings`, **When** they paste both GIS endpoints with a source-to-IFC field mapping for each, then enter one shared credential set, **Then** each endpoint maps records returned by its own read-only query, both use the shared credential, and each valid configured link is active with read-only status.
2. **Given** a GIS link has invalid JSON, a missing required schema, or an invalid endpoint, **When** the user saves, **Then** the configuration is rejected with a link-specific error and the prior valid configuration remains active.
3. **Given** a normal settings read or an unauthorized user, **When** GIS link settings are requested or edited, **Then** the shared credential value is never returned or logged and edits are denied without the application-settings permission.

---

### User Story 6 - Close and review an incident (Priority: P3)

As a NOC operator, I can close a completed incident and later review its brief, full response timeline, crew and contractor details, affected network information, and downloadable span map.

**Why this priority**: A complete archive supports handoffs, after-action review, and future communications after the live response has ended.

**Independent Test**: Close a test incident with mapped affected spans, then find it in Incident History and verify its closure brief, full timeline, contacts, and KMZ file.

**Acceptance Scenarios**:

1. **Given** all affected spans are restored, **When** an authorized operator closes the incident, **Then** a final incident brief and KMZ for affected GIS spans are available in history, and the incident is removed from active totals, rotation, and map highlights.
2. **Given** an incident still has unrepaired spans, **When** an operator closes it, **Then** the console warns which sections remain unresolved and requires explicit confirmation plus a written closure reason; the closure brief and history preserve the unresolved sections and reason.
3. **Given** closure succeeds but GIS geometry is unavailable, **When** the operator opens history, **Then** the incident, brief, and timeline remain available, the missing KMZ state is clearly identified, and an authorized operator can retry generation when geometry becomes available without changing the closed incident's restoration state or lifecycle.
4. **Given** an incident was closed earlier, **When** an authorized operator returns to Incident History, **Then** its details and artifacts remain available and it does not reappear in active totals or map highlights.

### Edge Cases

- The GIS source is unavailable, stale, or missing a route or span length; the console shows the data condition and does not invent geometry or a misleading restoration percentage.
- A route contains several spans, or only some spans are restored; progress is based on measured length, and unknown lengths are identified separately. For `sdm_Cable`, a null or zero `meters` value is unknown, not a measured zero.
- Newly discovered damage may extend or branch from the initial route; it must connect to the incident's existing GIS topology, be recorded as an additional splice-to-splice section, and leave the original A/Z endpoints unchanged.
- An added section that does not share a splice point or GIS span with the incident's existing topology is rejected rather than silently attached to the incident.
- Multiple incidents affect the same network span; each incident keeps its own repair state, while aggregate length totals do not count the same physical span twice.
- A restoration range whose splice-point endpoints are not both on the confirmed incident route or are not connected in route order is rejected without changing any span state.
- No incidents are active or no crews have yet been assigned; the console shows zero totals and a clear empty state without blocking incident creation.
- A crew is already assigned to another active incident; the operator is warned and cannot accidentally double-assign the same crew.
- No email contacts are available, the recipient list is empty, or delivery fails; no email is reported as sent and the incident record remains available for retry.
- An incident is closed with unrepaired spans or without a generated KMZ; closure preserves the outstanding work and clearly identifies unavailable artifacts in history.
- A pasted GIS schema is malformed or a GIS link fails authentication; the invalid configuration is not applied, the shared credential remains secret, and the other link continues to report its own status. If the GIS login/token flow has not been confirmed, live requests remain unavailable and IFC does not guess an authentication method or send credentials through an unauthenticated fallback.

## Requirements *(mandatory)*

### Functional Requirements

- **FR-001**: The system MUST provide Active Incidents and Incident History tabs and a top-right Add Incident button that opens the new-incident form in a dialog.
- **FR-002**: The system MUST restrict incident viewing and each management action to users with the corresponding IFC permissions; viewing permission alone MUST NOT grant editing, closing, or email-sending rights.
- **FR-003**: The new-incident form MUST capture incident start time, A/Z locations, starting and ending splice-point identifiers supplied by GIS, an on-site contact name and at least one phone number or email address, and zero or more initial AECC or contractor crews.
- **FR-004**: The form MUST allow an incident to be associated with applicable Network Order and Circuit ID records so affected network details and contacts can be found later.
- **FR-005**: The system MUST use GIS-provided start/end splice-point identifiers and an authoritative GIS trace or relationship result to determine the connected ordered route between them, including associated fiber spans, names, handholes, and measured lengths. IFC MUST NOT infer connectivity from coordinate proximity and MUST make confirmed route details available from the incident and map.
- **FR-006**: A temporary GIS outage or missing geometry MUST NOT discard an otherwise valid incident; the system MUST identify pending or stale GIS information and avoid presenting an unverified route as fact.
- **FR-007**: The active board map MUST show the pre-rendered fiber network without roadway layers. The base fiber appearance MUST be independently changeable, and incident-state colors MUST take precedence over the base style.
- **FR-008**: Each restoration section MUST be a connected route segment between any two selected splice points on a confirmed route snapshot associated with the incident and MAY include multiple GIS spans. For each open incident, unrepaired spans MUST display red; spans restored through a splice-to-splice section MUST display yellow while any affected span remains unrepaired; and all affected route snapshots MUST display green when all affected spans are restored. Closing an incident MUST remove only that incident's highlight.
- **FR-009**: Selecting an incident summary, map path, or affected span MUST open a breakdown of the incident, including its A/Z locations, splice points, spans, handholes, associated circuits, crews, damage/restoration state, and timeline.
- **FR-010**: The top summary MUST show AECC and contractor crews with a recorded dispatch time and no completion time, and total affected fiber length in both miles and kilometers. Each active-incident summary MUST show active duration, deployed crews, damaged length, and restoration percentage and MUST rotate every 10 seconds when multiple incidents are active. Aggregate length MUST count each unique GIS span ID once across active incidents and include restored spans until the incident closes.
- **FR-011**: The selected incident MUST provide a management panel below the active board for assigning crews, recording dispatch, on-site, work-start, and work-completion times, adding GIS-confirmed damaged sections between splice points on or connected to the incident topology, marking splice-to-splice route segments restored, adding text updates, preparing email, and closing the incident. Added sections MUST remain linked to the incident without changing its original A/Z endpoints.
- **FR-012**: Crew assignments MUST reference a stable crew identity that an operator can select or create inline, identify AECC or contractor affiliation, and retain crew/contractor names and available contact information as an assignment snapshot. The same crew identity MUST NOT be assigned to more than one active incident at a time without first being released from the prior assignment.
- **FR-013**: Restoration percentage MUST be calculated from source-measured lengths of the GIS spans restored within splice-to-splice sections divided by total measured affected fiber length. For `sdm_Cable`, IFC MUST use the `meters` source field; zero or null values MUST be treated as unknown. When any affected length is unknown, the console MUST identify the incomplete measurement and MUST NOT present the percentage as complete.
- **FR-014**: The incident timeline MUST retain chronological text updates with author and time and include crew milestones, damage/restoration changes, email outcomes, and closure.
- **FR-015**: The system MUST generate an editable incident summary from recorded incident facts and updates for use in quick email communications.
- **FR-016**: For email updates, the system MUST suggest affected-party contacts using linked Network Orders/Circuit IDs and the existing email contact directory, show the complete recipient list and content for operator review, and allow authorized operators to correct the draft before sending.
- **FR-017**: Incident email MUST use the existing Operational Email service. The system MUST retain the message, recipients, send time, and delivery outcome with the incident and MUST preserve a failed draft for correction or retry.
- **FR-018**: Closing an incident with unrepaired sections MUST require explicit confirmation and a non-empty closure reason (maximum 2,000 characters). The closure brief and history MUST preserve the unresolved sections and reason. Closure MUST remove the incident from active totals, rotation, and map highlights.
- **FR-019**: On closure, the system MUST generate and retain a factual incident brief and a downloadable KMZ of affected GIS spans when geometry is available. If geometry is unavailable, history MUST show the KMZ as unavailable without losing the incident or blocking closure; an authorized operator MUST be able to retry KMZ generation when the GIS source becomes available, with the retry outcome retained and the closed incident's lifecycle/restoration state unchanged.
- **FR-020**: Incident History MUST retain the incident details, full timeline, generated brief, crew and contractor names/contact details, associated network orders/circuit IDs, affected spans, and KMZ availability or download.
- **FR-021**: Incident start and event times MUST be entered and displayed in the application's America/Chicago time zone, with event order preserved. Fiber lengths MUST use consistent mile/kilometer conversions throughout the console.
- **FR-022**: The system MUST retain closed incidents during normal operation; routine closure MUST NOT delete their history or associated artifacts.
- **FR-023**: Application Settings MUST provide an authorized GIS Links editor where users with `Action: Manage Application Settings` can configure the two v1 GIS endpoint links defined in FR-025, each with its own source-to-IFC schema JSON for route, span, and point fields. Each valid saved link MUST be enabled automatically; the editor MUST show per-link status read-only and MUST NOT provide a separate enable/disable control. While the GIS owner has not confirmed the authentication flow, live requests MUST remain blocked and status MUST identify that the link is not yet verified. The editor MUST NOT accept arbitrary server-side request destinations.
- **FR-024**: The GIS Links editor MUST store one shared credential set separately from the links/schema JSON and apply it to both configured links. Credential values MUST be write-only in settings, MUST NOT be returned by ordinary reads or written to logs/version control, and each link's endpoint/schema/authentication failure MUST be distinguishable from the other link. Configuration MUST be valid before activation, and an invalid update MUST preserve the last valid configuration.
- **FR-025**: The GIS Links settings MUST support only `https://gis.aecc.com/arcgis/rest/services/Fiber/CrescentLink_Layer/FeatureServer/3` (`sdm_SplicePoint`) and `https://gis.aecc.com/arcgis/rest/services/Fiber/CrescentLink_Layer/FeatureServer/0` (`sdm_Cable`) for v1 feature queries. Require HTTPS and the exact host/path; reject other hosts/paths, userinfo, query/fragment components, and IP-literal hosts. Disable automatic redirects, reject every 3xx, and never forward credentials or tokens to redirect targets. Resolve DNS at connection time and pin the connection to approved addresses; reject loopback, link-local, metadata, multicast, unspecified, and other special-purpose addresses. A private range is permitted only after the GIS owner explicitly approves it. Any token or trace destination MUST be separately owner-approved and server-allowlisted before live use; adding feature destinations requires a reviewed server-side allowlist change. Each link MUST retain its own source-to-IFC field mapping and use the shared credential set. The supplied layer metadata reports source spatial reference WKID 26915, JSON/GeoJSON query formats, pagination support, and a 2,000-record query limit. For `sdm_Cable`, `meters` is the authoritative source length; zero/null means unknown, and valid meter values are converted to miles and kilometers for display. IFC MUST use read-only queries and MUST NOT invoke upstream create, update, or delete operations, regardless of the services' advertised edit capabilities. Actual feature values are queried at runtime; configuration and fixture tests MUST NOT require known live record values.

### Key Entities *(include if feature involves data)*

- **Fiber Incident**: The response record, including start and closure times, A/Z locations, splice endpoints, on-site contact, status, linked network orders/circuits, and current summary.
- **GIS Link Configuration**: An endpoint entry in the Application Settings JSON with its own source-to-IFC field mapping. A valid saved link is enabled automatically, its latest sanitized status is read-only, and no separate enable/disable control is provided; live requests remain blocked until the GIS owner confirms authentication. All entries use one separately stored shared, write-only GIS credential set.
- **Incident Route Snapshot**: An initial or added GIS-confirmed route between splice points, with ordered spans and source revision; an added route must connect to the incident's existing topology and does not change the original A/Z endpoints.
- **Fiber Network Feature**: GIS-supplied route, span, splice-point, and handhole identity, names, geometry, and measured length. For `sdm_Cable`, the source-measured length is `meters`; zero/null is unknown.
- **Affected Fiber Section**: A connected route segment bounded by two selected splice points; it may contain one or more GIS spans and may be added after incident creation when it connects to the incident's existing topology. Restoring the section updates every constituent span together and records the splice-point endpoints, measured length, and restoration time.
- **Crew Identity**: A stable, feature-owned identity for an AECC or contractor crew, selectable or creatable inline; it is not automatically a Resource Allocation person or piece of equipment.
- **Crew Assignment**: A crew identity assigned to an incident, including affiliation/name/contact snapshots and dispatch/on-site/work/completion milestones.
- **Incident Timeline Entry**: A timestamped operator note or incident event, including its author and any related crew, span, restoration, email, or closure action.
- **Incident Communication**: A summary or update draft and its recipient, content, send-time, and delivery-outcome record.
- **Incident Closure Archive**: The final brief, complete timeline, affected-span details, and KMZ artifact or its unavailable status.
- **Network Order/Circuit Contact**: An existing network-order or circuit reference and the associated affected-party contacts used to suggest email recipients.

## Success Criteria *(mandatory)*

### Measurable Outcomes

- **SC-001**: In a workflow exercise with a healthy GIS source, an authorized operator can create an incident and see its connected fiber route on the board in under 3 minutes.
- **SC-002**: Within 5 seconds of a saved crew, restoration, or timeline change, active-board users see the updated crew totals, incident details, and route status.
- **SC-003**: At least 90% of all operators expected to receive the `Fiber Incident Console` page grant correctly identify unrepaired, partially restored, and fully restored route sections from the map in a usability exercise. Measure the full eligible operator roster; report roster size and participation, and count nonparticipants as not demonstrated.
- **SC-004**: When associated contact data is available, an operator can review and send a factual incident update in under 2 minutes, and no update is sent before the recipients and message are shown for review.
- **SC-005**: Every closed incident appears in history with its final brief and complete timeline; incidents with complete GIS geometry also have a downloadable KMZ, while unavailable geometry is explicitly identified.
- **SC-006**: Active-board crew totals match dispatched, incomplete crew assignments and damaged-fiber totals match unique measured GIS span IDs; when any affected length is unknown, the console visibly flags the gap and withholds a complete restoration percentage.
- **SC-007**: An authorized settings manager can save the two GIS links with different schema JSON and one shared credential set and see each link use its own mapping; invalid schema updates leave the last valid configuration active, and normal settings reads never expose the shared credential.

## Assumptions

- The Resource Allocation page is a visual and workflow precedent; crew identities are feature-owned, selectable/creatable inline, and are not automatically treated as Resource Allocation personnel or equipment.
- A read-only GIS source is available to provide the fiber topology and descriptive details. The specific provider and refresh cadence are planning dependencies; a GIS outage must not prevent recording an incident or timeline update.
- Existing Network Orders/Circuits and Fiber email contacts are the default source for affected-party recipient suggestions. Operators review all suggested recipients before sending and may correct the recipient list.
- The GIS owner supplied layer metadata for `sdm_SplicePoint` (FeatureServer layer 3) and `sdm_Cable` (layer 0), including source field definitions, query formats, pagination support, a 2,000-record query limit, and spatial reference WKID 26915. Actual feature records/values are not known from this metadata and MUST be queried at runtime; no sample values are assumed. The operator selects GIS-provided start/end splice points, and the GIS source provides the authoritative connected ordered span route through a trace or relationship result. If the source cannot confirm connectivity, IFC does not infer a route from proximity. For `sdm_Cable`, `meters` is the source length; zero/null values are unknown, and valid values are converted to miles/kilometers for display. Each link has its own source-to-IFC mapping JSON and uses login credentials entered separately in Application Settings. The expected authentication exchanges those credentials for GIS access tokens; the GIS owner must confirm the exact exchange flow before live requests, and IFC does not guess or send credentials by another method. The endpoints were not accessed during planning, and future IFC requests MUST remain read-only.
- A stable crew identity can belong to only one active incident at a time. A crew counts as deployed after dispatch is recorded and remains deployed until completion is recorded. Aggregate damaged length counts each unique GIS span ID once and includes restored spans while its incident remains active.
- A repair section is selected between any two splice points on the confirmed incident route; it may include multiple GIS spans, and all constituent spans change restoration state together.
- Newly identified damage may be added as a GIS-confirmed splice-to-splice section only when it is connected to the incident's existing route/span topology; the original incident A/Z endpoints remain the initial report values.
- Restoration percentage is length-weighted. If any affected section lacks a usable measurement, the console flags the missing length and withholds a complete percentage.
- Miles and kilometers are both displayed from the same measured lengths. Incident times use the application's America/Chicago time zone.
- The base fiber line style is independently configurable from incident-state colors; v1 does not add a separate user-facing settings screen for that style.
- Closing an incident with unrepaired sections is allowed only after an explicit warning, confirmation, and a closure reason (maximum 2,000 characters); unresolved sections and the reason remain in the closure record even though the active map highlight is removed.
- The closure brief is a factual summary of saved incident details and timeline entries. The closure brief and KMZ are created when the incident closes; unavailable GIS geometry is identified and may be retried later.
- Normal closure does not remove incident history. Retention or deletion of archived incidents is a separate administrative policy and is outside this feature's normal workflow.
- v1 covers manual incident creation and response tracking; automatic incident creation, crew optimization, payroll, and changes to authoritative GIS topology are outside scope.
