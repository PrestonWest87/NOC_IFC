# Active C# Data Flows

## Runtime and database preparation

The one-shot `migrate` service applies EF Core migrations (adopting a Python-era Alembic `20261125_0025` database in place) and seeds defaults before the API, Worker, or Webhook starts. Each C# host checks that the shared SQLite file is at the latest EF migration; none runs schema DDL. On `main`, the hosts use the same `DATABASE_URL` and the existing v2.0.0-final `./data` volume.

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

Global Risk combines article categories, CISA, crime, warning counts, history, and configured scoring overrides, then persists daily scores. Internal Risk correlates hardware/software inventory with recent articles and CISA, serializes annotated asset data, and saves a snapshot. The Global Threat Brief separately reads up to 500 recent RSS/OSINT records without an application score/status filter, plus bounded CISA, cloud, regional-hazard, and 10-mile/24-hour crime inputs; fixed sections and scope-limited no-data language are validated before save. Internal and Unified Brief prompts use qualitative risk labels rather than CIS scoring diagnostics. All map batches must succeed for Global, Internal, and Unified briefs; incomplete output leaves the previous successful brief unchanged. Handoff summaries allow up to five minutes for bounded map/reduce work and otherwise return a source-only fallback with sanitized provider details when available.

## Operational Email and backups

Operational Email composition validates template fields/recipients/attachments and stores an immutable message/signature snapshot. Immediate sends record a delivery snapshot before invoking SMTP; scheduled messages are claimed by the Worker, delivered, and recorded before recurring schedules advance. Linked updates read only successfully sent source messages and retain company/circuit recipient scoping.

Full backups use SQLite's online snapshot API, fast-Deflate ZIP archives, and AES-256-GCM packages. Upload staging streams the encrypted file to the shared volume; the isolated `restore-preparer` migrator container authenticates, extracts, integrity-checks, migrates, invalidates restored credentials, and marks the prepared SQLite file ready. The UI shows preparation state and only offers restore when ready. The API restore coordinator publishes a global notice, waits for file operations, enters maintenance, drains API/Worker/Webhook writers, creates a safety snapshot, and atomically renames the prepared database into place with rollback sidecars. Host-only `NocIfc.Migrator restore` is the offline fallback.
