# Active C# Data Flows

## Runtime and database preparation

The one-shot `migrate` service applies EF Core migrations (adopting a Python-era Alembic `20261125_0025` database in place) and seeds defaults before the API, Worker, or Webhook starts. Each C# host checks that the shared SQLite file is at the latest EF migration; none runs schema DDL. On `dev`, the three hosts use the same `DATABASE_URL` and isolated `./data-dev` volume.

## RSS ingestion and article enrichment

1. The Worker reads active feed/keyword settings and links already published in the previous seven days.
2. `RssFeedClient` downloads feeds in groups of five and rejects responses above 8 MiB. `RssFeedFetchCommands` prohibits XML DTD resolution, parses item/entry nodes, scores title plus summary, categorizes the text, and extracts IOCs only for high-scoring cyber articles.
3. Each feed's candidate batch is inserted before moving to the next feed. After the run, `SqliteRssIngestionStore` removes exact-link duplicates and performs a bounded fuzzy-title pass (2,000 comparisons; fuzzy titles up to 128 characters). Near-duplicates beyond those bounds may remain.
4. The separate enrichment job claims bounded high-score articles, fetches public article content with redirect/address/size checks, saves at most 200,000 characters, and records failures for retry.

## CISA, cloud, crime, and telemetry

- CISA sync fetches the bounded Known Exploited Vulnerabilities JSON catalog, validates required fields, inserts missing CVEs, and leaves query lookbacks to `CisaKevQueries`.
- Cloud sync polls configured provider feeds (including the administrator-configured SAP tenant feed), reconciles outage/resolution state, and records Microsoft 365 feed freshness used by service status queries.
- Crime sync retrieves bounded Little Rock CAD data, normalizes Central-time timestamps, geocodes/cache-lookups, prunes old incidents, and marks proximity alerts only after successful sender delivery.
- Telemetry sync updates power/BGP/IODA data through the configured provider and stores synchronization results in SQLite.

## Regional hazards and map compilation

The Worker polls combined Arkansas/six-neighbor NWS alerts every minute and slower SPC/USGS/WFCA sources on the registry schedule. CAP expiry/update/cancel state and last-good feed metadata are persisted. County geometry is used for Arkansas/50-mile border coverage and fallback alert precision. `RegionalDataQueries` applies current-alert time checks, layer selection, WGS84 viewport filtering, and feed freshness; `RegionalMapQueries` rebuilds input rows from the caller's authorized locations and returns the positional six-value map contract. Wildfire incidents, perimeters, and footprints are filtered to the requested viewport when provided.

## SolarWinds and AIOps

The Webhook host bounds request bytes, validates configured signatures/timestamps, parses a JSON object, and enqueues it for the persistence worker. `SolarWindsWebhookNormalizer` maps payload fields and resolution state; `SqliteSolarWindsWebhookStore` writes alerts/resolutions and timeline events transactionally. The queue is bounded but process-local: accepted requests can be lost if the Webhook process exits before persistence.

The API reads unresolved alerts and site metadata through `AiopsDashboardQueries`, filters locations/events to allowed site types, and computes RCA clusters/root causes through `AiopsRcaAnalysisEngine`. AIOps workflow mutations validate site scope and write actor/timestamp metadata. The 10-second WebSocket hub sends per-user dashboard updates and revalidates session/grants while connected.

## Scoring, reports, and LLM work

Global Risk combines article categories, CISA, crime, warning counts, history, and configured scoring overrides, then persists daily scores. Internal Risk correlates hardware/software inventory with recent articles and CISA, serializes annotated asset data, and saves a snapshot. Unified, Global, Internal, Daily Fusion, custom, and handoff reports call the configured provider-aware LLM client with bounded inputs and token budgets; incomplete map/reduce responses are rejected instead of replacing the last successful brief.

## Fiber Incident Console

The React page reads the compact active board every 3 seconds and requests a viewport-scoped roadless fiber layer from the API. `SqliteFiberIncidentStore` snapshots Network Order/Circuit rows, route provenance, ordered sections/points, crew assignments, and timeline/audit changes in SQLite transactions. Unknown source lengths stay null; board totals deduplicate stable GIS span IDs and flag missing/conflicting measurements.

GIS settings are stored through the existing Application Settings path with separate mappings and a write-only shared credential. Reads/saves never probe upstream. `UnverifiedFiberNetworkProvider` currently returns an unavailable result without HTTP/DNS activity until the GIS owner confirms token exchange, destination/DNS rules, and authoritative route tracing. New incidents therefore save as `PENDING`; the map never draws a line between unconfirmed endpoints.

Incident updates create editable company-group drafts from saved circuit snapshots and Fiber contact suggestions. Preview/send preserves each company's circuit details, snapshots recipient groups before delivery, and calls the existing Operational Email composition/sender/history command. Each operational email/delivery ID is linked to an incident communication delivery; non-sensitive incident timeline/audit events record outcomes without copying recipient lists or message bodies into the global audit.

Closure checks unresolved spans and requires a reason when any remain. It creates a deterministic factual brief and bounded `doc.kml`-rooted KMZ from saved 2D WGS 84 geometry, then atomically stores closure, timeline/audit, and artifact state. An unavailable artifact does not undo closure. An authorized KMZ retry uses saved geometry first; if absent, it requires the currently verified GIS trace and stores a separate artifact without changing closed incident or restoration state.

## Operational Email and backups

Operational Email composition validates template fields/recipients/attachments and stores an immutable message/signature snapshot. Immediate sends record a delivery snapshot before invoking SMTP; scheduled messages are claimed by the Worker, delivered, and recorded before recurring schedules advance. Linked updates read only successfully sent source messages and retain company/circuit recipient scoping.

Full backups use SQLite's online snapshot API, fast-Deflate ZIP archives, and AES-256-GCM packages. Upload staging streams the encrypted file to the shared volume; the isolated `restore-preparer` migrator container authenticates, extracts, integrity-checks, migrates, invalidates restored credentials, and marks the prepared SQLite file ready. The UI shows preparation state and only offers restore when ready. The API restore coordinator publishes a global notice, waits for file operations, enters maintenance, drains API/Worker/Webhook writers, creates a safety snapshot, and atomically renames the prepared database into place with rollback sidecars. Host-only `NocIfc.Migrator restore` is the offline fallback.
