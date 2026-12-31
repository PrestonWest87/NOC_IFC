# Operations and Configuration Quick Reference

This is the fast lookup for the `main` C# production stack. Use `./compose-main.sh` for all Compose commands; it pins project `noc_ifc` even when a branch-switched `.env` still sets the dev project name. Scheduler definitions live in `src/NocIfc.Application/Features/Settings/SchedulerSettingsCommands.cs` and run in `src/NocIfc.Worker/SchedulerWorker.cs`.

## Service Commands

```bash
./compose-main.sh up --build -d
./compose-main.sh --profile dev up --build -d
./compose-main.sh ps
./compose-main.sh logs -f api
./compose-main.sh logs -f worker
./compose-main.sh logs -f webhook
./compose-main.sh logs -f web
./compose-main.sh restart api
./compose-main.sh up --build -d --force-recreate web
curl -fsS http://localhost:8101/health
curl -fsS http://localhost:8101/ready
```

## Ports

| Port | Service | Check |
|---:|---|---|
| 8100 | C# webhook | `curl http://localhost:8100/health` |
| 8101 | C# API and WebSocket | `/health`, `/ready`, `/ws?token=...` |
| 8501 | Production web (container 5173) | Browser or `curl` |
| 5173 | Vite dev web (container 5173) | Browser when `dev` profile is active |

Main defaults to project `noc_ifc`, uses `./data`, and attaches containers to Docker's built-in `bridge` network without allocating a new subnet. Nginx and Vite route to the API through the `noc-ifc-api` host-gateway alias. The `dev` branch uses its separate `noc-ifc-dev` project, `./data-dev`, and shifted ports; do not run the stacks under the same project.

## Operational Email

For linked Fiber Maintenance follow-ups, the Network Orders/Circuit IDs and paired A/Z locations carry into the composer and Maintenance Start, Maintenance Cancelled, and Maintenance Complete bodies. Network-order/circuit identifiers are bold in the sent HTML alternative; the plain-text version is retained.

For Fiber Outage, ONPAGE, linked outage messages, and grouped Fiber Maintenance Start/Cancelled/Complete notices:

- A BCC recipient receives circuit and network-order details only for circuits mapped to that recipient's Fiber-contact company.
- Other BCC recipients receive one copy per send occurrence without circuit details. The rest of the message is unchanged, and the active Global From address remains in To.

All outbound email uses the SMTP relay saved in **Settings > AI & SMTP**. This includes alerts, reports, recovery messages, and Operational Email. Save the relay before sending a test message. The Operational Email page grant controls access to that page. Only administrators can edit shared template defaults or signatures.

### Fiber routing and recipients

- Without selected circuits, Fiber Outage sends to Global From. With circuits, it sends one message per company, puts that company's mapped Fiber contacts in To, puts Global From in Cc, and includes only that company's circuits.
- Fiber Maintenance uses the same company-specific To routing. It supports administrator defaults and per-message Cc. Each circuit ID appears beside its A/Z locations, including in linked Maintenance Start, Cancelled, and Complete messages. Scheduled messages use the same company split.
- Fiber Outage and Fiber Outage Resolution provide Fiber-contact BCC pickers. Contacts in To are not automatically copied to BCC. Manually entered BCC recipients carry into linked messages.
- Grouped sources appear once in selectors. A linked update, resolution, or maintenance follow-up sends once for each company whose source message was delivered successfully.
- Fiber contact names and phone numbers are not copied into message text.
- Fiber Outage requires a manually entered nearest-crossroads Location. Network Orders/Circuit IDs are optional and do not fill the Location.
- Fiber Outage ONPAGE sends ONPAGE contacts to To and Global From to Cc. After-Hours ONPAGE remains To-only.

Planned maintenance windows use `MM/DD/YY HH:MM AM/PM` followed by the current CST/CDT label. Other date/time fields use that format and include a time-zone suffix only when the template defines one. Recurring schedules use `America/Chicago` and follow daylight-saving changes.

The Morning Report reads `SystemConfig.rolling_summary` when it is delivered. This is the latest Global Dashboard shift analysis. The email contains the saved text without a generated report header or executive-summary wrapper.

Fiber Outage follow-ups and resolutions require a successfully sent Fiber Outage source. Fiber Outage ONPAGE is a one-shot message and cannot be a source. A grouped outage source appears once in the selector; follow-ups go to each company that received the source successfully.

Maintenance Start, Maintenance Cancelled, and Maintenance Complete require a successfully sent Maintenance Notification or Fiber Maintenance Notification. They inherit the source details and recipients. Grouped Fiber Maintenance sources create one follow-up per company with a successful source delivery. All three templates support default Cc addresses that the sender can edit.

Administrators can manage optional signatures. Each message or schedule saves a snapshot of its signature. Deactivating a signature does not change existing schedules or delivery history.

Settings > Email Contacts contains separate Fiber company and ONPAGE department directories. Settings > Network Orders & Circuits contains ordered A/Z location, circuit/network-order ID, company, and reciprocal associated-circuit mappings. Users with the matching Settings tab grant can export these directories to CSV; network-order exports include semicolon-separated associated IDs. Selecting a circuit in Operational Email includes its immediate associations only; associations of auto-included circuits are not traversed. Each directory supports CSV imports; merge/update is the default and replace-all mode is explicit. Changes are administrator-only and audited without including row values in audit details.

Fiber Outage ONPAGE adds optional free-text Rcount, Maps URL, and Closest Hand Hole details. Follow-up and resolution messages no longer prompt for current status.

## Fiber Incident Console

The incident page uses `page.fiber-incidents` and separate `fiber.incidents.create`, `fiber.incidents.manage`, `fiber.incidents.communications.send`, and `fiber.incidents.close` action grants. Board summaries refresh every three seconds; company/type configuration, counted staffing groups and milestones, route restoration, timeline, company-group email, close, KMZ download, and retry behavior is documented in the [User Guide](../reference/WORKSPACE_BEHAVIOR.md).

The fiber network database editor is in Administration → ArcGIS integration. Enter the SQL Server name/IP/instance, optional database/port, and read-only SQL login; then add schema/table names, discover columns, and map point/cable fields. All SQL Server traffic comes from the `fiber-gateway` container (`FIBER_GATEWAY_TOKEN` must be set in `.env`); it uses certificate-validated TLS unless **Require TLS** is cleared, and runs only parameterized `SELECT` and metadata queries. It has no write operation.

## Environment Variables

Every variable, its default, its reader, and when it takes effect are in [the environment reference](../config/env_example.md). Notification-destination, crime, and SAP variables are fallbacks: a value saved in Settings > Application Settings takes precedence until **Reset to environment**. Replace the `.env.example` change-me placeholder for `DEFAULT_ADMIN_PASSWORD` before first startup.

## Frequency Controls

The C# registry in `SchedulerSettingsCommands.Registry` defines these 22 defaults; a user with scheduler-management permission may save a different validated value in Settings > Application Settings. NWS alert polling and the operational email queue are fixed at one minute and cannot be disabled.

| Behavior | C# registry key | Current value |
|---|---|---:|
| RSS fetch | `rss_fetch` | 5 minutes |
| Enrichment | `article_enrichment` | 3 minutes |
| Maintenance expiry | `maintenance_expiry` | 5 minutes |
| NWS active alerts | `nws_alerts` | 1 minute (fixed; cannot be disabled) |
| Regional hazards | `regional_hazards` | 7 minutes |
| Crime | `crime_fetch` | 10 minutes |
| Cloud | `cloud_outages` | 8 minutes |
| Telemetry | `telemetry_sync` | 6 minutes |
| Escalation | `tiered_alert_escalation` | 1 minute (cannot be disabled; 1–5 minute bound) |
| Database maintenance | `database_maintenance` | 60 minutes |
| Internal risk | `internal_risk` | 2 hours |
| Rolling shift summary | `rolling_summary` | 30 minutes |
| Internal asset brief | `internal_brief` | 3 hours |
| Unified brief | `unified_brief` | 6 hours |
| KEV | `cisa_kev` | 7 hours |
| Global brief | `global_brief` | Daily 02:00 America/Chicago |
| Daily Fusion report | `daily_fusion_report` | Daily 06:00 America/Chicago |
| Daily email | `daily_email_brief` | Daily 07:00 America/Chicago |
| Operational email queue | `operational_email_queue` | 1 minute (cannot be disabled) |
| Encrypted database backup | `database_backup` | Sunday 00:00 America/Chicago (cannot be disabled) |

The WebSocket dashboard broadcaster is independent of the scheduler and broadcasts every 10 seconds while clients are connected.

## Application-Level Controls

These persisted controls are managed through Settings.

- Article score: `Article.Score` is the effective 0–100 score; `ScoreBase`, `ManualScoreBoost`, `LegacyScore`, `ScoreStatus`, `ScoreMethodVersion`, and `ScoreDetailsJson` preserve the automated assessment, user boost, provenance, and explanations. Bands are Low 0–39, Watch 40–49, High 50–79, Critical 80–100.
- Keyword weights: `Keyword.weight`; they contribute to contextual scoring through `KeywordScorer` and do not independently determine article priority.
- Feed reliability: `FeedSource.ReliabilityTier` is `unknown`, `low`, `medium`, or `high`; unknown is neutral.
- CIS scoring mode and overrides: `scoring_mode`, criticality/lethality overrides, countermeasures, and risk offsets. Global Risk and Internal Risk expose score, level, status, evidence, components, and adjustments. Unified uses its calculated assessment internally for qualitative posture and narrative validation; the saved brief omits raw component scores, settings, and source-sync details.
- LLM provider/model/context: `SystemConfig` LLM fields; the provider-aware client discovers model metadata from Ollama `/api/show` or compatible `/v1/models` responses, honors published output maximums without a fixed application ceiling, and clamps requests to remaining context and the safety reserve. Large-brief workflows use the provider maximum (16,384-token fallback when unavailable); other workflows may retain smaller task budgets. Output-limit continuations are stitched. Offline `o200k_base`/`cl100k_base` tokenization adds an 8% margin (the conservative legacy fallback adds 25%). For vLLM, Administration → AI & integrations offers a shared Provider default / Enable / Disable reasoning mode plus saved per-brief overrides for Regional Grid weather, Global, Unified, Internal, Resource Readiness, and Infrastructure Stability. Per-brief Inherit uses the shared mode/provider default. Effective choices are sent as `chat_template_kwargs.enable_thinking`; Global Brief Qwen3.8 map/reduction defaults off only when both modes inherit. API and Worker inference calls share an application-level file admission gate: one active request and a one-second idle interval, without changing vLLM server settings; queue wait does not consume the inference HTTP timeout. Structured logs report estimated/actual prompt and completion tokens, cached tokens when exposed by the provider, queue wait, duration, and finish reason; prompts and responses are not logged. Successful, complete responses may be reused from the SQLite cache for six hours (maximum 512 entries); cache keys do not store prompt text or raw API keys. If limits are unpublished or discovery fails, the client uses 245,760 input and 16,384 output tokens; the configured context preference can be lower. See [LLM Pipeline](../architecture/LLM_PIPELINE.md).
- Notification destinations and cloud status feed: Settings > Application Settings; null overrides use the matching environment value.
- SMTP host, port, credentials, sender, and recipients: `SystemConfig`; the C# email sender delivers messages.
- SMTP relay settings: `SystemConfig`; the C# email sender reads them for every message.
- RSS sources: `FeedSource` rows managed from Settings; latest RSS/CISA/crime poll outcomes are stored in `threat_source_sync_state` and freshness is derived from the scheduled job interval.

## Safe Database Actions

Create and verify an encrypted full SQLite backup through Settings > Backup & Restore before destructive work. New packages include all database tables; `.env` secrets remain separate. Restore uses the coordinated maintenance-window procedure in [Maintenance](MAINTENANCE.md#restore-and-disaster-recovery). The legacy Settings JSON exports cover only supported application-model subsets and are not full database backups. C# services require the host-side Alembic migration/bootstrap to complete before startup.
