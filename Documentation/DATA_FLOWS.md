# Active C# Data Flows

## Runtime and database preparation

The one-shot `migrate` service applies EF Core migrations (adopting a Python-era Alembic `20261125_0025` database in place) and seeds defaults before the API, Worker, or Webhook starts. Each C# host checks that the shared SQLite file is at the latest EF migration; none runs schema DDL. On `main`, the three hosts share `DATABASE_URL` and `./data`; the dev branch uses its isolated `./data-dev` volume.

## RSS ingestion and article enrichment

1. The Worker reads active feed/keyword settings and links already published in the previous seven days. Each feed's configured reliability tier is kept separate from evidence confidence; historical articles whose display source cannot be mapped to one feed use `unknown` on rescore.
2. `RssFeedClient` downloads feeds in groups of five and rejects responses above 8 MiB. `RssFeedFetchCommands` prohibits XML DTD resolution, parses item/entry nodes, and uses `ArticleScorer` on bounded title/summary text. A scoring failure leaves the accepted article in the database as `unscored`; it does not discard the rest of the feed. High-priority cyber articles can produce IOCs.
3. Each feed's candidate batch is inserted before moving to later feeds. `SqliteRssIngestionStore` persists the score explanation and records each feed's latest sync outcome. After ingestion, it assigns non-destructive event groups for shared CVEs or qualifying same-category titles within 24 hours; one event counts once, and only distinct publisher hosts corroborate it.
4. The separate enrichment job claims bounded high-score articles, fetches public article content with redirect/address/size checks, saves at most 200,000 characters, and records failures for retry. Enrichment does not rewrite the score assessment.

## CISA, cloud, crime, and telemetry

- CISA sync fetches the bounded Known Exploited Vulnerabilities JSON catalog, validates required fields, inserts missing CVEs, and records success/empty/failure freshness in `threat_source_sync_state`; query lookbacks remain in `CisaKevQueries`.
- Cloud sync polls configured provider feeds (including the administrator-configured SAP tenant feed), reconciles outage/resolution state, and records Microsoft 365 feed freshness used by service status queries.
- Crime sync retrieves bounded Little Rock CAD data, normalizes Central-time timestamps, geocodes/cache-lookups, prunes old incidents, records source freshness, and marks proximity alerts only after successful sender delivery.
- Telemetry sync updates power/BGP/IODA data through the configured provider and stores synchronization results in SQLite.

## Regional hazards and map compilation

The Worker polls combined Arkansas/six-neighbor NWS alerts every minute and slower SPC/USGS/WFCA sources on the registry schedule. CAP expiry/update/cancel state and last-good feed metadata are persisted. County geometry is used for Arkansas/50-mile border coverage and fallback alert precision. `RegionalDataQueries` applies current-alert time checks, layer selection, WGS84 viewport filtering, and feed freshness; `RegionalMapQueries` rebuilds input rows from the caller's authorized locations and returns the positional six-value map contract. Wildfire incidents, perimeters, and footprints are filtered to the requested viewport when provided.

The Executive and Hazard tabs call `GET /regional/outlook`, which resolves the authenticated user's authorized locations server-side and fetches each unique coordinate's NWS seven-day point forecast with bounded concurrency. The response preserves per-site coverage/failure status and is not persisted; the NWS client caches successful forecasts for one hour. The same tabs use the cached SPC Day 1–3 GeoJSON for facility intersections. Extended SPC, SPC fire-weather, and WPC rainfall outlooks are linked as national products without site-level matching; wildfire and earthquake feeds are active-event observations only.

## SolarWinds and AIOps

The Webhook host bounds request bytes, validates configured signatures/timestamps, parses a JSON object, and enqueues it for the persistence worker. `SolarWindsWebhookNormalizer` maps payload fields and resolution state; `SqliteSolarWindsWebhookStore` writes alerts/resolutions and timeline events transactionally. The queue is bounded but process-local: accepted requests can be lost if the Webhook process exits before persistence.

The API reads unresolved alerts and site metadata through `AiopsDashboardQueries`, filters locations/events to allowed site types, and computes RCA clusters/root causes through `AiopsRcaAnalysisEngine`. AIOps workflow mutations validate site scope and write actor/timestamp metadata. The 10-second WebSocket hub sends per-user dashboard updates and revalidates session/grants while connected.

## Scoring, reports, and LLM work

Global Risk and Internal Risk use the shared article bands, event groups, and source-freshness state to create explicit `CisRiskAssessment` values. Each dashboard assessment reports score, level, evidence, component inputs, and completeness; Unified uses the more severe available Global/Internal score and marks missing or stale inputs partial. Internal snapshots retain their applied scoring details. Saved Global, Unified, and Internal briefs use narrative synthesis without raw CIS components, applied settings, or source-sync diagnostics; internal and unified synthesis receive qualitative posture labels, and generated level claims are validated against the calculated assessment. Failed or incomplete map/reduce runs leave the last successful brief intact.

## Fiber Incident Console

The React page reads the compact active board every 3 seconds and requests a viewport-scoped roadless fiber layer from the API. `SqliteFiberIncidentStore` snapshots Network Order/Circuit rows, route provenance, ordered sections/points, counted company/crew-type groups, and timeline/audit changes in SQLite transactions. Company/type configuration stores names only; each incident group snapshots its company/type labels, count, retained lead-name roster, primary lead name/phone/email, and milestones. Unknown source lengths stay null; board totals deduplicate stable source span IDs and flag missing/conflicting measurements. Detail mutations cancel older in-flight reads, apply the server-returned snapshot immediately, and refetch the exact incident query. Newly added damage therefore appears without reopening the dialog; the Affected spans section collapses and paginates 25 records at a time.

SQL Server connection settings, a write-only password, and point/cable table mappings are stored in the application's SQLite `system_config`. The SQL connector uses encrypted, certificate-validated SQL Authentication and `ApplicationIntent=ReadOnly`; its only operations are `SELECT 1` for connection testing and parameterized reads from `INFORMATION_SCHEMA.COLUMNS` for column discovery. Table mappings select required ICM roles and optional columns. No SQL insert/update/delete or schema-change command exists. The runtime ICM network provider remains unavailable until the real table geometry and cable endpoint topology are verified; new incidents stay `PENDING` and the map never fabricates geometry.

Incident updates create editable company-group drafts from saved circuit snapshots and Fiber contact suggestions. Preview/send preserves each company's circuit details, snapshots recipient groups before delivery, and calls the existing Operational Email composition/sender/history command. Each operational email/delivery ID is linked to an incident communication delivery; non-sensitive incident timeline/audit events record outcomes without copying recipient lists or message bodies into the global audit.

Closure checks unresolved spans and requires a reason when any remain. It creates a deterministic factual brief and bounded `doc.kml`-rooted KMZ from saved 2D WGS 84 geometry, then atomically stores closure, timeline/audit, and artifact state. After that commit, the API starts the separate AI brief in `DashboardBriefGenerationState` and returns its generation ID; the AI use case reads saved facts and stores the latest successful Markdown brief independently. It summarizes affected fiber with lengths and bounded route/section ranges rather than enumerating every span or splice point. AI latency/failure does not undo closure or replace the last successful AI brief. An unavailable artifact does not undo closure. An authorized KMZ retry uses saved geometry first; if absent, it requires the currently verified network source and mapped route topology, then stores a separate artifact without changing closed incident or restoration state.

## Operational Email and backups

Operational Email composition validates template fields/recipients/attachments and stores an immutable message/signature snapshot. Immediate sends record a delivery snapshot before invoking SMTP; scheduled messages are claimed by the Worker, delivered, and recorded before recurring schedules advance. Linked updates read only successfully sent source messages and retain company/circuit recipient scoping.

Full backups use SQLite's online snapshot API, fast-Deflate ZIP archives, and AES-256-GCM packages. Upload staging streams the encrypted file to the shared volume; the isolated `restore-preparer` migrator container authenticates, extracts, integrity-checks, migrates, invalidates restored credentials, and marks the prepared SQLite file ready. The UI shows preparation state and only offers restore when ready. The API restore coordinator publishes a global notice, waits for file operations, enters maintenance, drains API/Worker/Webhook writers, creates a safety snapshot, and atomically renames the prepared database into place with rollback sidecars. Host-only `NocIfc.Migrator restore` is the offline fallback.
