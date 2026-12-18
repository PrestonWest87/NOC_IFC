# NOC Intelligence Fusion Center

The NOC Intelligence Fusion Center (IFC) is an operations and intelligence workspace for Network Operations Centers. It brings cyber threat intelligence, infrastructure alerts, weather, physical security events, vulnerability data, telemetry, and internal asset risk into one place so operators can understand what is happening, determine what matters, and respond consistently.

The project is designed for teams that need more than a feed reader or a monitoring console. It connects outside intelligence to the organization’s own sites and assets, correlates related alerts, calculates risk, produces operational briefings, and supports the handoff from detection to investigation, dispatch, and reporting.

## What It Does

The IFC continuously follows an ingest, analyze, respond, and communicate workflow:

1. Collects information from configured external sources and internal integrations.
2. Cleans, categorizes, scores, deduplicates, and stores the information.
3. Connects related cyber, infrastructure, environmental, and physical events.
4. Highlights risk to sites, services, equipment, and critical assets.
5. Gives operators tools to investigate, acknowledge, dispatch, document, and report.
6. Sends scheduled briefs and operational notifications to the appropriate recipients.

## Who It Is For

- NOC analysts monitoring live infrastructure and external threats.
- Shift leads preparing handoffs and daily operational summaries.
- Incident responders investigating infrastructure or cyber events.
- Operations managers reviewing risk, trends, assets, and service impact.
- Administrators managing users, permissions, sites, feeds, AI, email, and system settings.

## Main Workspace Areas

### Global Dashboards

Provides the high-level operating picture, including operational metrics, global risk, internal asset risk, threat trends, and the Unified Brief. This is the best starting point for a shift lead or manager who needs the current situation before opening individual events.

### Threat Telemetry

Collects and organizes RSS and OSINT articles, CISA Known Exploited Vulnerabilities, cloud provider outages, and nearby crime incidents. Analysts can filter, search, pin, and review scored intelligence.

### Regional Grid

Maps monitored sites against weather and environmental conditions. It combines National Weather Service alerts, NOAA/SPC outlooks, USGS earthquakes, wildfire information, and other regional hazard data with site locations and districts.

### Threat Hunting

Provides an IOC matrix, article search, OSINT pivots, a hunt builder, and Elastic SIEM support. Extracted indicators can be reviewed in context and used to pivot into additional intelligence sources.

### Keyword Analysis

Explains how the intelligence corpus is being scored and categorized. Operators can review keyword weights, trigger frequency, score contribution, article categories, score distributions, keyword timelines, category/keyword relationships, and the articles behind a match. Authorized users can also recategorize the stored article corpus.

The page is available at `/#/keyword-analysis` and requires the `page.keyword-analysis` permission. Recategorization additionally requires `ai.functions.trigger`.

### AIOps RCA

Correlates SolarWinds and operational alerts by site and device type. The correlation engine identifies likely root causes, patient-zero candidates, fleet-wide outages, cascades, chronic patterns, and P1-P5 response priorities. Analysts can investigate, acknowledge, dispatch, manage maintenance windows, generate tickets, and review situation reports.

### Shift Logbook

Captures shift activity and handoff notes. Entries can be reviewed by day or period, summarized with AI, and retained as an operational record. Soft deletion preserves the audit context while removing an entry from normal views.

### Reporting

Generates daily fusion reports, custom intelligence reports, shared report-library entries, and email broadcasts. The Unified, Global Threat, and Internal Asset Risk briefs combine multiple data domains instead of presenting isolated feed summaries.

### Operational Email

Provides maintenance and fiber-maintenance notices, technician-dispatch request, fiber-outage and Fiber Outage ONPAGE messages with linked progress/resolution updates, After-Hours ONPAGE, and Morning Reports containing the latest Global Dashboard shift analysis. Fiber Maintenance splits selected circuits into company-specific messages, sends each company's mapped contacts in To, and copies Global From on Cc. Fiber Outage and Fiber Outage Resolution use Fiber-contact BCC recipients; Fiber Outage ONPAGE sends selected ONPAGE contacts to To and Global From on Cc. Network Orders/Circuit IDs fill A/Z locations on Fiber Maintenance and carry into linked Maintenance Complete messages. Structured Network Orders/Circuit IDs are bold in sent HTML alternatives while the plain-text version remains unchanged. Fiber Outage uses a manually entered Location and optional circuit IDs. Planned maintenance windows use `MM/DD/YY HH:MM AM/PM` with the current CST/CDT label; other date/time fields use that format and append a timezone suffix where their template includes one. Administrators manage shared defaults and reusable signatures. Authorized users can compose or schedule one-time/daily/weekly sends, all using the selected global sender profile.

### Settings and Administration

Administrators can manage:

- Users, roles, page permissions, action permissions, and site-type access.
- Fiber/ONPAGE email contacts and A/Z circuit/network-order references with associated-circuit groups.
- Monitored locations, districts, priorities, and maintenance information.
- Hardware and software asset inventories.
- RSS and intelligence sources.
- Keyword weights and scoring behavior.
- AI/LLM and SMTP settings.
- Themes, profiles, backups, restore operations, and controlled maintenance actions.

## How Information Is Connected

The IFC uses a common infrastructure vocabulary for correlation:

| Domain | Examples |
|---|---|
| `INTERNET` | VSAT, cellular, SD-WAN, modem, radio, ISP links (`PRIMARY_INTERNET` is a compatibility alias) |
| `COMMS_EQUIPMENT` | Firewalls, routers, switches, gateways, wireless equipment |
| `POWER_SUPPLIES` | UPS, PDU, ATS, batteries, generators, HVAC controls |
| `RTU` | Remote terminal units and field controllers |
| `SCADA` | PLCs, meters, substations, relays, and control systems |
| `COMPUTE` | Servers, virtual machines, storage, SAN, NAS, and hosts |
| `FACILITIES` | Access control, cameras, buildings, and physical systems |

This classification lets the system compare alerts across sites and infrastructure layers. The engine's canonical Internet domain is `INTERNET`; `PRIMARY_INTERNET` is accepted as a compatibility alias when normalizing incoming hints. For example, multiple communications alerts at several sites may indicate a provider or fleet outage rather than unrelated local failures.

## Information Sources

The system can use the following source categories:

- RSS and Atom cybersecurity, news, and threat-intelligence feeds.
- CISA Known Exploited Vulnerabilities.
- SolarWinds Orion webhook alerts.
- National Weather Service and NOAA/SPC hazard data.
- USGS earthquake data.
- Wildfire and regional geospatial sources.
- Cloud provider status pages.
- BGP, routing, and network telemetry sources.
- Elasticsearch events for SIEM-oriented workflows.
- Little Rock police CAD incidents, geocoded and measured from the configured Little Rock headquarters point; proximity notifications use the configured headquarters distance, not each monitored site's coordinates.
- Hardware and software asset inventories.
- OpenAI-compatible or local LLM providers configured in Settings.
- SMTP for reports, alerts, tickets, and notifications.

External source availability varies. A source can be temporarily blocked, unavailable, rate-limited, or return no new records without indicating that the IFC itself is down.

## Runtime Overview

The tracked `compose.yaml` includes `compose.dev-c.yaml` (a retained filename) and runs the C# API, Worker, SolarWinds Webhook, Fiber Gateway, and existing React/Nginx frontend. The Python runtime and migration tooling have been removed. On `main`, Compose uses the production project `noc_ifc`, the `./data` database directory, and host ports 8101/8100/8501 (optional Vite HMR: 5173).

```text
Analyst browser
      |
      v
React web workspace :8501
      |
      +---- REST API host :8101
      |             |
      |             v
      |       ./data/noc_fusion.db
      |
      +---- Worker: scheduled collection, scoring, briefs, escalation

SolarWinds Orion ---> Webhook gateway host :8100 ---> Same database
```

| Service | Purpose | Host port |
|---|---|---:|
| `api` | REST API, authentication, health checks, and live WebSocket updates | 8101 |
| `worker` | Scheduled ingestion, enrichment, scoring, reports, maintenance, and escalation | None |
| `webhook` | SolarWinds request validation and alert processing | 8100 |
| `fiber-gateway` | Private SQL Server gateway inside the API network namespace | None |
| `web` | Production React workspace served by nginx | 8501 (container 5173) |
| `web-dev` | Optional Vite development workspace with hot reload | 5173 (container 5173) |

The main Compose project is named `noc_ifc` and stores SQLite data in `./data`. Use `./compose-main.sh` for all Compose commands; it pins the project name even if a dev `.env` still sets `COMPOSE_PROJECT_NAME=noc-ifc-dev`. Main's `NOC_MAIN_*` settings are isolated from dev's generic `NOC_*` values, so the dev data directory and ports are ignored. Keep `.env` local (it is ignored by Git) and store production credentials there.

## Quick Start

### Requirements

- Docker Engine 24 or newer is recommended.
- Docker Compose v2 is recommended.
- At least 4 GB of available memory is recommended for a small deployment.
- Outbound access to configured data sources is required for ingestion.
- An LLM provider is optional, but required for AI-generated briefs and summaries.

### Start the C# Stack

```bash
cp .env.example .env
```

Set `DEFAULT_ADMIN_PASSWORD` in `.env` before the first startup, create the data directory, then build and start the services. Use `./compose-main.sh` for all Compose commands on `main`; it forces project `noc_ifc` even if `.env` still contains the dev project name. The one-shot `migrate` service creates a database, adopts a compatible Alembic `20261125_0025` database in place, or applies pending EF migrations before seeding defaults. Back up an existing `data` database and stop prior writers before startup:

```bash
mkdir -p data
sudo chown -R 10001:10001 data
sudo chmod u+rwx data
./compose-main.sh up --build -d
```

Open `http://localhost:8501` locally or `http://<server-ip>:8501` from the LAN, then sign in as `admin` using the configured password. If reusing an existing `.env` from the dev checkout, main ignores its generic data/port overrides but still reads its application credentials; use the production settings from `.env.example`.

Verify the deployment:

```bash
./compose-main.sh ps
curl http://localhost:8101/health
curl http://localhost:8101/ready
curl http://localhost:8100/health
curl http://localhost:8501/health
```

### Development Mode (Vite HMR)

The optional `dev` profile adds Vite on host port `5173` alongside the production web container:

```bash
./compose-main.sh --profile dev up --build -d
```

Open `http://localhost:5173` for hot reload; API and WebSocket requests proxy to the C# backend on host port `8101`.

## Initial Configuration

The complete environment template is [`.env.example`](./.env.example). The most important values are:

| Setting | Why it matters |
|---|---|
| `DATABASE_URL` | Selects the SQLite database file. |
| `DEFAULT_ADMIN_PASSWORD` | Creates the first administrator when the database has no users. |
| `NOC_MAIN_CORS_ORIGINS` | Sets the API's `CORS_ORIGINS` allowlist for the main Compose stack. |
| `RISK_ALERT_RECIPIENTS` | Enables risk and daily brief recipients. |
| `REMEDYFORCE_TICKET_EMAIL` | Required for tiered escalation ticket dispatch. |
| `NOC_NOTIFY_EMAIL` | Receives after-hours NOC notifications. |
| `NOC_ONPAGE_EMAIL` | Receives after-hours paging for NOC/SWF device categories. |
| `ITNETWORK_ONPAGE_EMAIL` | Receives after-hours paging for network and other device categories. |
| `WEBHOOK_HMAC_SECRET` | Enables signed SolarWinds webhook validation when configured. |
| `ELASTIC_URL`, `ELASTIC_API_KEY` | Enable Elastic-backed telemetry workflows. |
| `ELASTIC_VERIFY_CERTS`, `ELASTIC_CA_CERTS` | Configure Elasticsearch TLS verification and an optional CA bundle. |
| `ELASTIC_REQUEST_TIMEOUT`, `ELASTIC_MAX_RESULTS` | Bound Elasticsearch request duration and result volume. |
| `DEMO_SEED_DATA` | Adds synthetic assets for disposable demonstrations. Keep false in production. |

SMTP and LLM provider details are configured in the Settings page under the AI & SMTP area and stored in the application configuration. They are not additional `SMTP_*` or `LLM_API_URL` environment variables in the current runtime.

Alert destinations and Elastic connection settings can also be edited in Settings > Application Settings > Notification destinations and Elastic integration. The values above remain environment fallbacks; saved database overrides apply to API and worker processes without a restart. The AI provider selector supports OpenAI-compatible endpoints, Ollama’s OpenAI-compatible and native APIs, and vLLM. Local endpoints must be reachable from the API container.

## Automated Operations

The worker runs scheduled jobs without requiring an analyst to trigger each collection manually:

| Activity | Frequency |
|---|---:|
| Alert escalation | Every 1 minute |
| Article enrichment | Every 3 minutes |
| RSS ingestion | Every 5 minutes |
| Maintenance expiry checks | Every 5 minutes |
| Telemetry sync | Every 6 minutes |
| Regional hazards | Every 7 minutes |
| Cloud status | Every 8 minutes |
| Crime data | Every 10 minutes |
| Rolling shift summary | Every 30 minutes |
| Database maintenance | Every 60 minutes |
| Internal risk snapshot | Every 2 hours |
| Internal asset brief | Every 3 hours |
| Unified brief | Every 6 hours |
| CISA KEV sync | Every 7 hours |
| Global Threat Brief | Daily at 02:00 |
| Daily email brief | 07:00 Central time |
| Daily Fusion report | Daily at 06:00 Central time |
| Encrypted full-database backup | Sunday at 00:00 Central time; retains the latest three scheduled packages |

The scheduler prevents the same job from overlapping with itself and limits concurrent scheduled work. External errors are logged and do not intentionally stop the scheduler loop.

## Alerting and Response

Tiered escalation uses Central Time business hours, Monday through Friday from 06:00 to 20:00. It considers:

- P1-P5 priority and response windows.
- Day-shift versus after-hours routing.
- Cascade and fleet-outage context.
- Repeated node flapping and cooldown windows.
- Routine after-hours site cooldowns. Maintenance is separate and does not suppress alert escalation.
- Ticket, notification, and on-page destinations.

The system does not dispatch tickets unless `REMEDYFORCE_TICKET_EMAIL` is configured. Email delivery also requires a valid, enabled SMTP configuration in Settings.

## Authentication and Permissions

Users authenticate with database-backed session tokens. The system is not using JWT authentication. Access is role-based: each user holds zero or more roles, and their access is the union of those roles' permissions and site types. Roles hold:

- Page permissions for workspace areas (`page.*`).
- Tab permissions for page sections (`tab.*`).
- Abilities for operations such as dispatching RCA tickets, including eleven delegable administration areas.
- Site types for facility-level access.

Full administrative access is the `system.admin` permission, not a role name. Permission IDs are exact and case-sensitive; each also has a display label. The complete catalog, built-in roles, and enforcement boundaries are in [Permissions](./Documentation/PERMISSIONS.md). Examples:

- `aiops.tickets.dispatch` (Action: Dispatch RCA Tickets)
- `aiops.maintenance.manage` (Action: Manage Site Maintenance)
- `tab.admin.assets` (Tab: Settings -> Internal Assets)
- `backup.manage` (Admin: Backup & Restore)

The frontend hides unavailable areas, but the backend also checks protected operations.

## SolarWinds Webhook

Configure SolarWinds or another compatible ITSM source to send:

```text
POST http://<host>:8100/webhook/solarwinds
Content-Type: application/json
```

The gateway validates request size and, when configured, HMAC signatures and timestamps. It extracts device and alert fields, classifies the device into the shared infrastructure domains, detects resolution messages, and stores the alert for correlation.

Basic connectivity check:

```bash
curl http://localhost:8100/health
```

## Common Operator Commands

```bash
# View service state
./compose-main.sh ps

# Follow individual service logs
./compose-main.sh logs -f api
./compose-main.sh logs -f worker
./compose-main.sh logs -f webhook
./compose-main.sh logs -f web

# Restart one service
./compose-main.sh restart api

# Rebuild the frontend
./compose-main.sh up --build -d --force-recreate web

# Check API and database readiness
curl http://localhost:8101/health
curl http://localhost:8101/ready
```

Before database maintenance or a reset, create a verified backup. Do not remove the database as a first troubleshooting step.

## Security and Deployment Guidance

- Keep `.env` out of version control.
- Set a unique administrator password before first boot.
- Restrict `NOC_MAIN_CORS_ORIGINS` to approved browser origins; Compose passes it to the API as `CORS_ORIGINS`.
- Restrict webhook host port `8100` to approved webhook senders.
- Restrict the API host port `8101` to trusted networks or protect it with a firewall and reverse proxy.
- Use HTTPS through a reverse proxy for production access.
- Keep the API, worker, and webhook on the same host with access to the shared SQLite data directory.
- Back up the database before migrations, restores, or destructive administrative actions.
- Treat LLM, SMTP, Elastic, and webhook credentials as operational secrets.

## Documentation Map

The detailed documentation is organized under [`Documentation/`](./Documentation/); begin with its [index](./Documentation/README.md):

| Need | Guide |
|---|---|
| Install and configure | [Getting Started](./Documentation/GETTING_STARTED.md) |
| Deploy and harden | [Deployment](./Documentation/DEPLOYMENT.md) |
| Understand the system | [Architecture](./Documentation/ARCHITECTURE.md) |
| Review page, tab, action, and site-type access | [Permissions](./Documentation/PERMISSIONS.md) |
| Use the workspace | [User Guide](./Documentation/USER_GUIDE.md) |
| Review REST endpoints | [API Reference](./Documentation/API.md) |
| Understand data storage | [Database Schema](./Documentation/DATABASE_SCHEMA.md) |
| Check migration compatibility for older SQLite databases | [Migration Compatibility](./Documentation/MIGRATION_COMPATIBILITY.md) |
| Understand scheduled work | [Scheduler](./Documentation/SCHEDULER.md) |
| Change frequencies and settings | [Operations Reference](./Documentation/OPERATIONS_REFERENCE.md) |
| Diagnose problems | [Troubleshooting](./Documentation/TROUBLESHOOTING.md) |
| Work with Git and GitHub safely | [Git Operations](./Documentation/GIT_OPERATIONS.md) |
| Maintain, back up, and recover production | [Maintenance Guide](./Documentation/MAINTENANCE.md) |
| Follow ingestion and trigger flows | [Data Flows](./Documentation/DATA_FLOWS.md), [Trigger Flows](./Documentation/TRIGGER_ACTION_FLOWS.md) |
| Find per-file source detail and the documentation standard | [Code Reference](./Documentation/CODE_REFERENCE.md) |
| Review the documentation audit | [Documentation Audit](./Documentation/DOCUMENTATION_AUDIT.md) |
| Review changes | [Changelog](./CHANGELOG.md) |

`Documentation/` is the only documentation root. `Documentation/src/` mirrors the active C# backend; `Documentation/web/src/` mirrors the React frontend. Each tracked runtime/support source file has a source-linked page. Scaffolded EF entity and generated migration files are documented per folder; QA tests are excluded from per-file pages.

## AI-Generated Project Disclaimer

Please note that this project—including its core logic, UI components, and documentation—was written by an AI coding agent through OpenCode (also available via the OpenCode GitHub App).

The code generation heavily leveraged the Big Pickle model and OpenAI's GPT-5.6 Luna (Medium). While the output has been reviewed by a human, the reviewer considers themselves a novice at best. Please deploy and use this codebase with caution, review critical security paths manually, and be aware that the AI may have introduced unoptimized patterns, hallucinations, or unintended bugs.

## License

See [LICENSE](./LICENSE).
