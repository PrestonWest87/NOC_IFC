# Feature Specification: Fiber Incident Console

**Feature Branch**: `002-fiber-incident-console`

**Created**: 2026-12-11

**Status**: Draft

**Input**: User description: "A fiber incident management console with an active-incident dashboard and map, crew and restoration tracking, affected-party email updates, and closed-incident history."

## Clarifications

### Session 2026-12-11

- Q: Should restoration be tracked for entire source spans, measured portions within a span, or both? → A: Track restoration for the connected route segment between any two selected splice points; the segment may include multiple spans and is not limited to one entire span.
- Q: Can operators add a damaged splice-to-splice section outside the incident’s original start-to-end route? → A: Yes, when the new section is along or attached to the same fiber route/span; add it to the same incident and keep the original A/Z endpoints.
- Q: What contact details must an incident’s on-site contact include? → A: Require a name and at least one contact method: phone or email.
- Q: May an operator close an incident while affected sections remain unrestored? → A: Yes, after explicit confirmation and a written closure reason; preserve the unresolved sections and reason in history.
- Q: How should incident staffing and its reusable options be represented? → A: Manage companies and their crew types separately from incidents. Each incident has at most one counted group per configured crew type; operators enter one or more lead names on the incident group.
- Q: Who records crew milestone times, and what does Released mean? → A: IFC assigns the server's current UTC time when an operator records a group milestone. Released is terminal, ends deployed and incomplete counting, and does not require Work completed.
- Q: Which network data source should ICM use? → A: Connect directly to SQL Server rather than using ArcGIS REST.
- Q: How should the SQL Server be reached and authenticated? → A: Configure server name, explicit IP, named instance (SQL Browser/UDP 1434), optional fixed TCP port/catalog, and SQL Authentication username/password with trusted TLS.
- Q: How should source tables and columns be selected? → A: The operator enters schema/table names, requests column metadata, classifies each table as point or cable, and maps required ICM roles plus optional selected columns.
- Q: What SQL permissions may IFC use? → A: The SQL login will be configured read-only by the operator. IFC may issue only connection/metadata/SELECT operations and will never write to the source database.
- Q: What are the spatial geometry and cable endpoint columns? → A: Not yet known; inspect the configured schema and map them before enabling runtime ICM map/route queries. Do not infer topology from coordinate proximity.
- Q: Where will integration testing occur? → A: This checkout is a test environment and must not connect to production. Most live integration testing will be performed in the production environment by the operator.

### Session 2026-12-18

- Q: Where do primary crew lead contacts belong? → A: Store an optional primary lead name and validated phone/email on each incident crew group, separate from the existing `leadNames[]` roster. A lead name may be blank, but each group must have a valid phone number or single email address. Collect contacts on initial creation and later group assignment/editing, validate client and server-side, and show field-level errors. Crew-type configuration stores names only. Migrate saved type contacts to every matching existing incident group, then drop the type contact columns; contacts for unused types have no matching group and are discarded.

## User Scenarios & Testing *(mandatory)*

### User Story 1 - Open a fiber incident and locate its route (Priority: P1)

As a NOC operator, I can record a new fiber incident with its start time, A/Z locations, starting and ending splice points, on-site contact, and any company/crew-type groups initially assigned with their own lead contacts, so responders share a clear starting record and see the affected network path.

**Why this priority**: Incident response needs a trusted incident record and affected route before crews can coordinate restoration.

**Independent Test**: Configure a company and crew type, then with a fake SQL-backed network source containing a connected route create one incident with a counted group, roster lead names, and a valid group contact. Verify its saved details, route snapshot, staffing/contact snapshot, and active map highlight. Until the source geometry/topology mapping is confirmed, verify creation remains pending without drawing an inferred route.

**Acceptance Scenarios**:

1. **Given** a user authorized to create incidents, a configured crew type, and a verified SQL-backed route source, **When** they select the Add Incident button, complete the dialog with an on-site contact and optional counted staffing groups with roster names and a valid lead contact, and save, **Then** the incident appears with the entered details and its confirmed affected route is highlighted red.
2. **Given** the SQL source or required geometry/topology mapping is unavailable, **When** the user saves an otherwise valid incident, **Then** the incident and updates are retained, its route is marked pending/unavailable, and the console does not draw an invented path.
3. **Given** the configured source confirms a selected splice point does not exist or endpoints are disconnected, **When** the user attempts to save, **Then** the form identifies the invalid route and retains the entered values for correction.
4. **Given** a user can view incidents but lacks incident-creation permission, **When** they attempt to create an incident, **Then** the incident is not created and the user is told they lack permission.

---

### User Story 2 - Monitor active incidents and affected fiber (Priority: P1)

As a NOC operator, I can see the response load and current restoration state across active incidents, then open a specific incident from either its rotating summary or map path.

**Why this priority**: The console is an operating picture for prioritizing concurrent fiber incidents and seeing restoration progress at a glance.

**Independent Test**: Load multiple active incidents with different crew counts and span states, then verify the totals, rotating incident details, map colors, and incident selection.

**Acceptance Scenarios**:

1. **Given** active incidents with counted company/crew-type groups and measured damaged spans, **When** an operator views the console, **Then** the top bar shows assigned, dispatched, deployed, and incomplete crew totals with a company/crew-type breakdown and total damaged fiber in miles and kilometers; released groups are no longer deployed or incomplete.
2. **Given** more than one active incident, **When** the rotating summary is running, **Then** it changes incidents every 10 seconds, and an operator can select an incident directly to see its breakdown.
3. **Given** an incident has unrepaired and restored sections, **When** the map is displayed, **Then** unrepaired sections are red and restored sections are yellow; when every affected section is restored, the incident route is green.
4. **Given** two active incidents share or overlap a fiber span, **When** one incident is closed, **Then** only that incident's highlight is removed and the other incident remains visible and selectable.
5. **Given** the fiber network layer is displayed, **When** an operator views the map, **Then** it contains no roadway layer, its base appearance is distinct from incident status colors, and incident overlays remain visible when the base appearance changes.
6. **Given** an operator selects an incident or affected span from the map, **When** its breakdown opens, **Then** the operator can review the A/Z locations, splice points, span names, handholes, associated circuits, counted staffing groups and leads, restoration state, and timeline.

---

### User Story 3 - Coordinate crews and record restoration (Priority: P2)

As an incident coordinator, I can use configured companies and crew types to assign counted incident groups with roster names and group-specific lead contacts, record group response milestones, identify damaged spans, mark repairs complete, and keep a chronological record of decisions and progress.

**Why this priority**: Reliable crew timing and span-level repair status make the board's totals and restoration progress useful for field coordination.

**Independent Test**: Configure a company and crew type, add a counted group with roster names and a valid primary lead contact to an active incident, edit that contact, record dispatch/on-site/work/release milestones, add affected spans, restore a splice-to-splice range, and verify the timeline and length-based progress.

**Acceptance Scenarios**:

1. **Given** an authorized manager, **When** they configure a company and one or more crew types in the separate Companies & Crew Types area, **Then** those name-only options are available for incident staffing and no lead contact is shared across incidents.
2. **Given** an active incident and a configured crew type, **When** an authorized operator assigns a group, **Then** the group records its crew count, one or more roster lead names, and its own primary lead contact, snapshots the company and crew-type names, and supports group-level dispatch, on-site, work-start, work-completion, and release milestones using server timestamps.
3. **Given** a group has not completed work, **When** an operator records Released, **Then** the server records the time, the group becomes terminal and stops counting as deployed or incomplete, and Work completed is not required.
4. **Given** an operator tries to edit a released group or record another milestone for it, **When** the request is submitted, **Then** the API refuses the change.
5. **Given** an active incident with several affected spans, **When** an operator marks the route segment between two splice points as restored, **Then** every source span in that connected segment is updated together, the timeline records both splice-point endpoints, and the incident percentage is recalculated by restored fiber length rather than span count.
6. **Given** an incident is in progress, **When** an operator adds a text update, **Then** the update appears in chronological order with its author and time and remains part of the incident record.
7. **Given** crew-group and incident events have been recorded, **When** an operator reviews them, **Then** event times appear in America/Chicago time and miles and kilometers agree for the same measured lengths.
8. **Given** an affected section has no usable length, **When** an operator reviews restoration progress, **Then** the missing measurement is identified and no complete restoration percentage is shown.
9. **Given** an active incident and newly discovered damage along or attached to its existing source route/span, **When** an operator adds a source-confirmed section using its splice-point endpoints, **Then** it is attached to the same incident, its unique spans contribute to the active damage totals/map/history, the incident detail's Affected spans list shows the new damaged span without closing/reopening the dialog, and the original A/Z endpoints remain unchanged.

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

### User Story 5 - Configure a read-only SQL Server source (Priority: P2)

As an authorized application settings manager, I can configure a SQL Server target and read-only login, enter point/cable schema and table names, discover their columns, map required ICM roles, and select optional columns so the incident console can interpret the network data.

**Why this priority**: The incident map and route operations depend on a verified mapping from the operator's database schema to ICM's point, span, geometry, and topology fields.

**Independent Test**: Use a fake SQL metadata client to configure a server, save a write-only password, discover point/cable columns, map required roles, and round-trip selected fields. Verify invalid target/mapping inputs are rejected, ordinary reads never return the password, and the SQL client exposes only read-only operations.

**Acceptance Scenarios**:

1. **Given** a user with `Action: Manage Application Settings`, **When** they save SQL Server connection details and a SQL login, **Then** the username is visible, the password is write-only, and the connection test uses only `SELECT 1` with TLS validation.
2. **Given** a saved SQL Server connection, **When** the operator enters a schema/table and discovers columns, **Then** the API returns column metadata from a parameterized `INFORMATION_SCHEMA.COLUMNS` query without returning source row values.
3. **Given** point/cable table metadata, **When** the operator maps point geometry or coordinates, cable geometry and from/to node IDs, required IFC values, and optional fields, **Then** valid mappings persist per table and invalid/incomplete mappings are rejected without replacing the previous configuration.
4. **Given** an unauthorized user or a connection configured without a read-only password, **When** they attempt a write, test, or discovery action, **Then** the action is denied by permissions or reports `CREDENTIALS_NOT_CONFIGURED`; settings reads never return the SQL password.
5. **Given** the current test environment, **When** connection setup and column discovery are tested, **Then** tests use a fake SQL client and do not contact production or perform any SQL writes.

---

### User Story 6 - Close and review an incident (Priority: P3)

As a NOC operator, I can close a completed incident and later review its factual close-out, AI-generated brief, full response timeline, company/crew-type group and lead snapshots, affected network information, and downloadable span map.

**Why this priority**: A complete archive supports handoffs, after-action review, and future communications after the live response has ended.

**Independent Test**: Close a test incident with mapped affected spans, then find it in Incident History and verify its factual close-out, generated AI brief, full timeline, contacts, and KMZ file.

**Acceptance Scenarios**:

1. **Given** all affected spans are restored and AI is configured, **When** an authorized operator closes the incident, **Then** closure commits without waiting for the LLM, starts AI brief generation from the saved closed record, and retains the factual close-out and KMZ state in history; the incident is removed from active totals, rotation, and map highlights.
2. **Given** an incident still has unrepaired spans, **When** an operator closes it, **Then** the console warns which sections remain unresolved and requires explicit confirmation plus a written closure reason; the closure brief and history preserve the unresolved sections and reason.
3. **Given** closure succeeds but source geometry is unavailable, **When** the operator opens history, **Then** the incident, brief, and timeline remain available, the missing KMZ state is clearly identified, and an authorized operator can retry generation when geometry becomes available without changing the closed incident's restoration state or lifecycle.
4. **Given** an incident was closed earlier, **When** an authorized operator returns to Incident History, **Then** its details, factual close-out, latest saved AI brief, and artifacts remain available and it does not reappear in active totals or map highlights.

### Edge Cases

- The SQL source is unavailable, stale, or missing a route or span length; the console shows the data condition and does not invent geometry or a misleading restoration percentage.
- A route contains several spans, or only some spans are restored; progress is based on measured length, and unknown lengths are identified separately. A null or zero value in the configured measured-length column is unknown, not a measured zero.
- Newly discovered damage may extend or branch from the initial route; it must connect to the incident's existing source topology, be recorded as an additional splice-to-splice section, and leave the original A/Z endpoints unchanged.
- An added section that does not share a splice point or source span with the incident's existing topology is rejected rather than silently attached to the incident.
- Multiple incidents affect the same network span; each incident keeps its own repair state, while aggregate length totals do not count the same physical span twice.
- A restoration range whose splice-point endpoints are not both on the confirmed incident route or are not connected in route order is rejected without changing any span state.
- No incidents are active or no crews have yet been assigned; the console shows zero totals and a clear empty state without blocking incident creation.
- A company or crew type is renamed after an incident group is created; the group retains its original company/type name snapshots.
- A group lead name may be blank, but each incident crew group must have at least one valid phone number or single email address; invalid contact values or a missing contact method are rejected with errors associated with the relevant fields. The separate `leadNames[]` roster remains required.
- An incident cannot have duplicate groups for the same crew type; the operator edits that group's count/leads instead. Company or crew-type deletion is refused while dependent types or incident groups exist.
- A group count is outside 1–500, its lead list is empty, has more than 20 entries, or includes duplicate/invalid names; the write is rejected.
- A group is Released before Work completed; it remains a valid terminal state, is no longer deployed or incomplete, and cannot be changed afterwards.
- No email contacts are available, the recipient list is empty, or delivery fails; no email is reported as sent and the incident record remains available for retry.
- An incident is closed with unrepaired spans or without a generated KMZ; closure preserves the outstanding work and clearly identifies unavailable artifacts in history.
- A SQL connection fails authentication, a table is not visible, or a required column mapping is invalid; the password remains secret and the last valid table configuration is preserved. Runtime route/map access remains unavailable until geometry and connectivity mappings are confirmed.

## Requirements *(mandatory)*

### Functional Requirements

- **FR-001**: The system MUST provide Active Incidents and Incident History tabs and a top-right Add Incident button that opens the new-incident form in a dialog.
- **FR-002**: The system MUST restrict incident viewing and each management action to users with the corresponding IFC permissions; viewing permission alone MUST NOT grant editing, closing, or email-sending rights.
- **FR-003**: The new-incident form MUST capture incident start time, A/Z locations, starting and ending splice-point identifiers supplied by the configured source, an on-site contact name and at least one phone number or email address, and zero or more initial company/crew-type groups with a count, one or more roster lead names, and a group-specific primary lead contact (optional name plus a valid phone or single email address).
- **FR-004**: The form MUST allow an incident to be associated with applicable Network Order and Circuit ID records so affected network details and contacts can be found later.
- **FR-005**: The system MUST use mapped point/cable data and explicit cable from/to node IDs to determine the connected ordered route between selected splice points, including associated spans, names, geometry, and measured lengths. IFC MUST NOT infer connectivity from coordinate proximity and MUST make only validated route details available from the incident and map.
- **FR-006**: A temporary SQL Server outage, missing table, or unverified geometry/topology mapping MUST NOT discard an otherwise valid incident; the system MUST identify pending or unavailable source data and avoid presenting an unverified route as fact.
- **FR-007**: The active board map MUST show the pre-rendered fiber network without roadway layers. The base fiber appearance MUST be independently changeable, and incident-state colors MUST take precedence over the base style.
- **FR-008**: Each restoration section MUST be a connected route segment between any two selected splice points on a confirmed route snapshot associated with the incident and MAY include multiple source spans. For each open incident, unrepaired spans MUST display red; spans restored through a splice-to-splice section MUST display yellow while any affected span remains unrepaired; and all affected route snapshots MUST display green when all affected spans are restored. Closing an incident MUST remove only that incident's highlight.
- **FR-009**: Selecting an incident summary, map path, or affected span MUST open a breakdown of the incident, including its A/Z locations, splice points, spans, handholes, associated circuits, counted staffing groups and leads, damage/restoration state, and timeline. A newly added damaged span MUST appear in the detail dialog's Affected spans list after the mutation succeeds.
- **FR-010**: The top summary MUST show assigned, dispatched, deployed, and incomplete crew counts by company and crew type, and total affected fiber length in both miles and kilometers. Each active-incident summary MUST show active duration, deployed crews, damaged length, and restoration percentage and MUST rotate every 10 seconds when multiple incidents are active. Released groups MUST stop counting as deployed or incomplete without requiring Work completed. Aggregate length MUST count each unique source span ID once across active incidents and include restored spans until the incident closes.
- **FR-011**: The selected incident MUST provide a management panel below the active board for assigning and editing counted company/crew-type groups, roster lead names, and each group's primary lead contact; recording group-level dispatch/on-site/work-start/work-completion/release milestones; adding source-confirmed damaged sections between splice points on or connected to the incident topology; marking splice-to-splice route segments restored; adding text updates; preparing email; and closing the incident. The server MUST assign milestone timestamps. Added sections MUST remain linked to the incident without changing its original A/Z endpoints.
- **FR-012**: Authorized managers MUST be able to configure company and crew-type names separately from incidents. Crew-type configuration MUST NOT store lead contacts. Each incident group MUST reference a configured crew type, snapshot its company and crew-type names, record a crew count from 1 to 500, contain one to 20 unique roster lead names, and store a primary lead contact with an optional name plus at least one valid phone number or single email address. The primary lead name MAY be blank. The client and server MUST validate each contact field, and the UI MUST show errors beside affected fields. Each incident MUST have at most one group per crew type. Configuration edits MUST NOT rewrite existing incident snapshots. A Released group MUST be terminal; it need not have Work completed and MUST no longer count as deployed or incomplete.
- **FR-013**: Restoration percentage MUST be calculated from source-measured lengths of spans restored within splice-to-splice sections divided by total measured affected fiber length. The cable table's configured measured-length column is authoritative; zero or null values MUST be treated as unknown. When any affected length is unknown, the console MUST identify the incomplete measurement and MUST NOT present the percentage as complete.
- **FR-014**: The incident timeline MUST retain chronological text updates with author and time and include group assignment/updates/milestones, damage/restoration changes, email outcomes, and closure.
- **FR-015**: The system MUST generate an editable incident summary from recorded incident facts and updates for use in quick email communications.
- **FR-016**: For email updates, the system MUST suggest affected-party contacts using linked Network Orders/Circuit IDs and the existing email contact directory, show the complete recipient list and content for operator review, and allow authorized operators to correct the draft before sending.
- **FR-017**: Incident email MUST use the existing Operational Email service. The system MUST retain the message, recipients, send time, and delivery outcome with the incident and MUST preserve a failed draft for correction or retry.
- **FR-018**: Closing an incident with unrepaired sections MUST require explicit confirmation and a non-empty closure reason (maximum 2,000 characters). The closure brief and history MUST preserve the unresolved sections and reason. Closure MUST remove the incident from active totals, rotation, and map highlights.
- **FR-019**: On closure, the system MUST generate and retain a factual incident brief and a downloadable KMZ of affected source spans when geometry is available. If geometry is unavailable, history MUST show the KMZ as unavailable without losing the incident or blocking closure; an authorized operator MUST be able to retry KMZ generation when the configured source becomes available, with the retry outcome retained and the closed incident's lifecycle/restoration state unchanged.
- **FR-020**: Incident History MUST retain the incident details, full timeline, generated brief, company/crew-type/lead snapshots and group counts, associated network orders/circuit IDs, affected spans, and KMZ availability or download.
- **FR-021**: Incident start and event times MUST be entered and displayed in the application's America/Chicago time zone, with event order preserved. Fiber lengths MUST use consistent mile/kilometer conversions throughout the console.
- **FR-022**: The system MUST retain closed incidents during normal operation; routine closure MUST NOT delete their history or associated artifacts.
- **FR-023**: Application Settings MUST provide an authorized Fiber Network Database panel where users with `settings.application.manage` can configure SQL Server server name, explicit IP, named instance or optional TCP port, optional catalog, SQL username, and a write-only password. SQL credentials MUST NOT be returned by ordinary reads or included in logs/audit details. TLS certificate validation MUST remain enabled. The source login MUST be read-only.
- **FR-024**: The panel MUST let authorized managers enter schema/table names for point/cable sources, request their column metadata, map required ICM roles (IDs, names, point kind, geometry/coordinates, measured length, and cable from/to IDs), and select optional columns. Metadata requests MUST be parameterized and return no table row values. Invalid mappings MUST preserve the last valid saved configuration.
- **FR-025**: SQL Server setup MUST accept no arbitrary SQL or full connection string. Connection testing MUST execute only `SELECT 1`; column discovery MUST execute only a bounded parameterized `SELECT` from `INFORMATION_SCHEMA.COLUMNS`. IFC MUST NOT send insert/update/delete/DDL or schema-changing statements to the source database. SQL identifiers from the UI MUST be parameters during metadata discovery, and the app MUST set `ApplicationIntent=ReadOnly` as an additional routing hint. A database/catalog may be omitted to use the SQL login's default. No production SQL connection is made from the test environment.
- **FR-026**: After a successful incident close, the system MUST start AI brief generation in the background using the saved closed incident. AI latency or failure MUST NOT roll back closure. The generated AI brief MUST be saved separately from the factual closure brief and be available from Incident History; empty or failed generation MUST preserve the last successfully saved AI brief. Manual generation/regeneration continues to require `reports.generate`.
- **FR-027**: AI brief facts MUST summarize affected fiber with total lengths and concise route/section ranges and restoration counts. They MUST NOT enumerate every source span or splice point when the incident has many spans; a bounded set of route ranges may identify their start/end splice points.

### Key Entities *(include if feature involves data)*

- **Fiber Incident**: The response record, including start and closure times, A/Z locations, splice endpoints, on-site contact, status, linked network orders/circuits, and current summary.
- **Fiber Network Database Configuration**: SQL Server connection details plus a write-only password and manually configured point/cable schema/table mappings stored in Application Settings.
- **Incident Route Snapshot**: An initial or added source-confirmed route between splice points, with ordered spans and source revision; an added route must connect to the incident's existing topology and does not change the original A/Z endpoints.
- **Fiber Network Feature**: A source-table row mapped to IFC point, span, splice-point, or handhole identity, names, geometry, and measured length.
- **Affected Fiber Section**: A connected route segment bounded by two selected splice points; it may contain one or more source spans and may be added after incident creation when it connects to the incident's existing topology. Restoring the section updates every constituent span together and records the splice-point endpoints, measured length, and restoration time.
- **Incident Company**: A reusable company configured separately from incident staffing.
- **Incident Crew Type**: A reusable name-only crew type belonging to a company.
- **Incident Crew Group**: A counted group on one incident, tied to a configured crew type and storing company/type name snapshots, a crew count, the retained `leadNames[]` roster, its own optional lead name and required phone-or-email contact, and group-level dispatch/on-site/work/completion/release milestones.
- **Incident Timeline Entry**: A timestamped operator note or incident event, including its author and any related crew, span, restoration, email, or closure action.
- **Incident Communication**: A summary or update draft and its recipient, content, send-time, and delivery-outcome record.
- **Incident Closure Archive**: The final brief, complete timeline, affected-span details, and KMZ artifact or its unavailable status.
- **AI Incident Brief**: A separately stored Markdown narrative derived from the closed incident's saved facts; it is generated asynchronously and can be read from Incident History.
- **Network Order/Circuit Contact**: An existing network-order or circuit reference and the associated affected-party contacts used to suggest email recipients.

## Success Criteria *(mandatory)*

### Measurable Outcomes

- **SC-001**: In a workflow exercise with a verified SQL-backed source, an authorized operator can create an incident and see its connected fiber route on the board in under 3 minutes.
- **SC-002**: Within 5 seconds of a saved crew-group, restoration, damage-route, or timeline change, active-board users see updated group totals and the incident detail shows the saved groups, spans, and route status.
- **SC-003**: At least 90% of all operators expected to receive the `Fiber Incident Console` page grant correctly identify unrepaired, partially restored, and fully restored route sections from the map in a usability exercise. Measure the full eligible operator roster; report roster size and participation, and count nonparticipants as not demonstrated.
- **SC-004**: When associated contact data is available, an operator can review and send a factual incident update in under 2 minutes, and no update is sent before the recipients and message are shown for review.
- **SC-005**: Every closed incident appears in history with its factual close-out and complete timeline; its AI brief is available after successful background generation. Incidents with complete source geometry also have a downloadable KMZ, while unavailable geometry is explicitly identified.
- **SC-006**: Active-board staffing totals match group counts and their recorded milestones; Released groups do not count as deployed or incomplete. Damaged-fiber totals match unique measured source span IDs; when any affected length is unknown, the console visibly flags the gap and withholds a complete restoration percentage.
- **SC-007**: An authorized settings manager can save a SQL Server target and read-only login, discover columns for point/cable tables, and map each table independently; invalid updates leave the last valid configuration active, and ordinary settings reads never expose the password.

## Assumptions

- Company and crew-type name configuration is separate from incident-specific staffing. Each group owns its primary lead contact separately from its `leadNames[]` roster. The migration copies saved crew-type contacts to every matching existing group before removing the type fields; unused-type contacts have no matching group and are discarded. Later changes to group contacts or company/type configuration do not rewrite other incidents' snapshots.
- A SQL Server database will provide fiber topology and descriptive details through a login configured with read-only permissions. The production database/catalog and actual schema are operator-provided; a database outage must not prevent recording an incident or timeline update.
- Existing Network Orders/Circuits and Fiber email contacts are the default source for affected-party recipient suggestions. Operators review all suggested recipients before sending and may correct the recipient list.
- The database table names, source column names, spatial types/SRID, point-kind codes, measured-length column, and cable endpoint relationships are unknown until column discovery is performed in the intended environment. The operator maps these columns in Application Settings. IFC does not infer route connectivity from coordinate proximity. Every source operation MUST remain read-only, and the test environment MUST NOT connect to production.
- Each incident can contain at most one group for a configured crew type. A group counts as deployed after dispatch until Work completed or Released; Released is terminal and does not require Work completed. Released groups are also excluded from incomplete counts. Aggregate damaged length counts each unique source span ID once and includes restored spans while its incident remains active.
- A repair section is selected between any two splice points on the confirmed incident route; it may include multiple source spans, and all constituent spans change restoration state together.
- Newly identified damage may be added as a source-confirmed splice-to-splice section only when it is connected to the incident's existing route/span topology; the original incident A/Z endpoints remain the initial report values.
- Restoration percentage is length-weighted. If any affected section lacks a usable measurement, the console flags the missing length and withholds a complete percentage.
- Miles and kilometers are both displayed from the same measured lengths. Incident times use the application's America/Chicago time zone.
- The base fiber line style is independently configurable from incident-state colors; v1 does not add a separate user-facing settings screen for that style.
- Closing an incident with unrepaired sections is allowed only after an explicit warning, confirmation, and a closure reason (maximum 2,000 characters); unresolved sections and the reason remain in the closure record even though the active map highlight is removed.
- The closure brief is a factual summary of saved incident details and timeline entries. It and the KMZ state are saved when the incident closes; unavailable source geometry is identified and may be retried later. The AI brief is separate, starts asynchronously after closure, and uses the saved route ranges/section counts rather than enumerating every span.
- Normal closure does not remove incident history. Retention or deletion of archived incidents is a separate administrative policy and is outside this feature's normal workflow.
- v1 covers manual incident creation and response tracking; automatic incident creation, crew optimization, payroll, and changes to authoritative source topology are outside scope.
