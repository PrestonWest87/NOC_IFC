# NOC Intelligence Fusion Center — Database Schema Reference

> **Schema authority:** EF Core migrations under `src/NocIfc.Infrastructure/Persistence/EntityFramework/Migrations/`, applied by the `migrate` service; baseline `Baseline_Alembic_20261125_0025` reproduces the retired Alembic head `20261125_0025`
> **Active runtime:** C# API/Worker/Webhook over SQLite through raw-SQL stores in `NocIfc.Infrastructure.Persistence.Sqlite` and the EF Core model `NocIfcDbContext`
> **Last aligned with dev after adding the LLM completion cache:** 2026-12-28

The table inventory and column names reflect the shared SQLite schema used by the C# runtime, including RBAC role-assignment and Fiber Incident state. EF migrations define the persisted schema. The EF entity model mirrors application tables; infrastructure-only tables such as `llm_completion_cache` are migration-owned and accessed through bounded raw-SQL adapters.

---

## Table of Contents

1. [Entity-Relationship Overview](#1-entity-relationship-overview)
2. [Complete Table Reference](#2-complete-table-reference)
3. [Schema Evolution Strategy](#3-schema-evolution-strategy)
4. [Index Strategy](#4-index-strategy)
5. [Startup Migration and Bootstrap Sequence](#5-startup-migration-and-bootstrap-sequence)
6. [Key Design Decisions](#6-key-design-decisions)
7. [Data Retention Policies](#7-data-retention-policies)

---

## 1. Entity-Relationship Overview

Most operational relationships are logical rather than enforced foreign keys. The account-session, recovery-request/token, account-audit, Operational Email, site-contact, role-assignment (`role_permissions`, `role_site_types`, `user_roles`), Resource Management (`equipment`, `equipment_categories`, `personnel`, `resource_site_statuses`), and Fiber Incident child-snapshot, staffing-configuration, delivery, and artifact tables declare database foreign keys; `scheduler_job_config` and legacy name-based relationships do not. The bundled SQLite library enforces declared foreign keys on the C# connections (see Section 6); application deletion/import paths still check and clean dependent rows themselves so callers get clear errors.

The legacy ER diagram is conceptual: its `(FK→)` labels do not distinguish enforced constraints from logical joins. In particular, `user_weather_prefs.username`, and `extracted_iocs.article_id` are not SQL-enforced foreign keys; Section 6 lists the actual constraints.

```
┌─────────────────────┐       ┌─────────────────────┐
│        users         │       │        roles         │
│─────────────────────│       │─────────────────────│
│ id            (PK)  │       │ id            (PK)  │
│ username      (UQ)  │       │ name          (UQ)  │
│ session_token       │       └──────────┬──────────┘
│ full_name           │     user_roles ──┤ role_permissions (role_id, permission_id)
│ account_type        │  (user_id,role_id)└ role_site_types (role_id, site_type)
│ email (nullable)    │
│ email_verified_at   │
│ is_active           │
│ created_at          │
│ last_login_at       │
│ last_activity_at    │
│ job_title           │
│ contact_info        │
│ default_shift       │
└────────┬────────────┘       │     user_weather_    │
         │                    │       prefs           │
         │                    │─────────────────────│
         │                    │ id            (PK)  │
          │                    │ username (logical)   │
         │                    │ alert_type           │
         │                    └─────────────────────┘
         │
         │  user_roles.user_id = users.id (many roles per user)
         │
         ├──── shift_logs.analyst  (user.username)
         ├──── shift_logs.author_role  (one of the author's role names)
         ├──── saved_reports.author  (user.username)
         └──── node_aliases.mapped_location_name
              (logical — node name → site)

┌─────────────────────┐       ┌─────────────────────┐
│     articles         │       │   extracted_iocs     │
│─────────────────────│       │─────────────────────│
│ id            (PK)  │◄─ ─ ─ │ article_id (logical)│
│ title               │       │ indicator_type       │
│ link          (UQ)  │       │ indicator_value      │
│ summary             │       │ context              │
│ published_date      │       │ detected_at          │
│ source              │       └─────────────────────┘
│ score               │
│ category            │       ┌─────────────────────┐
│ keywords_found(JSON)│       │   keyword_scoring     │
│ is_bubbled          │       │─────────────────────│
│ story_group         │       │ articles.score ←    │
│ human_feedback(legacy)│      │   keyword.weight     │
│ ai_bluf             │       └─────────────────────┘
│ is_pinned           │
└─────────────────────┘

┌─────────────────────┐       ┌─────────────────────┐
│ solarwinds_alerts    │       │  monitored_locations │
│─────────────────────│       │─────────────────────│
│ id            (PK)  │       │ id            (PK)  │
│ node_name           │       │ name          (UQ)  │──┐
│ mapped_location ────│─ ─ ─ ─│ lat                 │  │
│ is_dispatched       │       │ lon                 │  │
│ is_ticketed         │       │ loc_type            │  │
│ is_correlated       │       │ district            │  │
│ acknowledged_by     │       │ priority            │  │
│ dispatched_by       │       │ under_maintenance   │  │
│ ai_root_cause       │       │ status_modified_by  │  │
└─────────────────────┘       │ status_modified_at  │  │
                              │ last_auto_ticket    │  │
┌─────────────────────┐       │ last_escalation_*   │  │
│   timeline_events    │       └─────────────────────┘  │
│─────────────────────│                                  │
│ id            (PK)  │       ┌─────────────────────┐   │
│ source              │       │   node_aliases       │   │
│ event_type          │       │─────────────────────│   │
│ message             │       │ id            (PK)  │   │
│ timestamp           │       │ node_pattern        │   │
└─────────────────────┘       │ mapped_location_name│───┘
                              │ confidence_score    │   │
┌─────────────────────┐       │ is_verified         │   │
│   system_config      │       └─────────────────────┘   │
│─────────────────────│                                  │
│ id            (PK)  │  singleton row                   │
│ llm_* (endpoint,    │                                  │
│   api_key, model)   │                                  │
│ smtp_* (server,     │                                  │
│   port, user, pass, │                                  │
│   sender, rcpt,     │                                  │
│   enabled)          │                                  │
│ scoring_mode        │                                  │
│ *_override_*        │                                  │
│ unified_brief       │                                  │
│ rolling_summary     │                                  │
│ last_global_risk    │                                  │
│ last_internal_risk  │                                  │
│ alerted_eq_ids      │                                  │
└─────────────────────┘                                  │
                                                         │
┌─────────────────────┐  logical FK via name strings     │
│  crime_incidents     │  to monitored_locations          │
│─────────────────────│  (lat/lon proximity matching)    │
│ id            (PK)  │                                  │
│ category            │       ┌─────────────────────┐    │
│ raw_title           │       │   cve_items          │    │
│ timestamp           │       │─────────────────────│    │
│ severity            │       │ id            (PK)  │    │
│ lat / lon           │       │ cve_id        (UQ)  │    │
│ is_alert_dispatched │       │ vendor / product    │    │
└─────────────────────┘       │ date_added          │    │
                              └─────────────────────┘    │
┌─────────────────────┐                                  │
│   internal_risk_    │       ┌─────────────────────┐    │
│     snapshots       │       │  daily_threat_scores │    │
│─────────────────────│       │─────────────────────│    │
│ id            (PK)  │       │ id            (PK)  │    │
│ timestamp           │       │ record_date   (UQ)  │    │
│ score / risk_level  │       │ cyber/physical      │    │
│ total_assets        │       │   _points/_baseline │    │
│ hw_data_json        │       └─────────────────────┘    │
│ sw_data_json        │                                  │
└─────────────────────┘       ┌─────────────────────┐    │
                              │   daily_briefings    │    │
┌─────────────────────┐       │─────────────────────│    │
│ regional_hazards     │       │ id            (PK)  │    │
│─────────────────────│       │ report_date   (UQ)  │    │
│ id            (PK)  │       │ content             │    │
│ hazard_id     (UQ)  │       └─────────────────────┘    │
│ hazard_type         │                                  │
│ severity            │       ┌─────────────────────┐    │
│ updated_at          │       │   software_assets    │    │
└─────────────────────┘       │─────────────────────│    │
                              │ id            (PK)  │    │
┌─────────────────────┐       │ name          (UQ)  │    │
│ regional_outages     │       └─────────────────────┘    │
│─────────────────────│                                  │
│ id            (PK)  │       ┌─────────────────────┐    │
│ outage_type         │       │  hardware_assets     │    │
│ lat / lon           │       │─────────────────────│    │
│ is_resolved         │       │ id            (PK)  │    │
└─────────────────────┘       │ ip_address     (UQ) │    │
                              │ asset_name          │    │
┌─────────────────────┐       │ risk_score          │    │
│  cloud_outages       │       │ *_vulnerabilities   │    │
│─────────────────────│       └─────────────────────┘    │
│ id            (PK)  │                                  │
│ provider            │       ┌─────────────────────┐    │
│ is_resolved         │       │   elastic_events     │    │
│ updated_at          │       │─────────────────────│    │
└─────────────────────┘       │ id            (PK)  │ ← String PK!
                              │ timestamp           │    │
┌─────────────────────┐       │ severity            │    │
│  bgp_anomalies       │       │ source_ip           │    │
│─────────────────────│       └─────────────────────┘    │
│ id            (PK)  │                                  │
│ asn                 │       ┌─────────────────────┐    │
│ is_resolved         │       │   feed_sources       │    │
└─────────────────────┘       │─────────────────────│    │
                              │ id            (PK)  │    │
┌─────────────────────┐       │ url           (UQ)  │    │
│    saved_reports     │       │ is_active           │    │
│─────────────────────│       └─────────────────────┘    │
│ id            (PK)  │                                  │
│ author              │       ┌─────────────────────┐    │
│ created_at          │       │   geojson_cache      │    │
└─────────────────────┘       │─────────────────────│    │
                              │ feed_name     (PK)  │ ← String PK!
┌─────────────────────┐       │ data          (JSON)│    │
│     keywords         │       └─────────────────────┘    │
│─────────────────────│                                  │
│ id            (PK)  │                                  │
│ word          (UQ)  │                                  │
│ weight              │                                  │
└─────────────────────┘                                  │
```

### Relationship Summary

| Source Table | Source Column | → | Target Table | Target Column | Nature |
|---|---|---|---|---|---|
| `user_roles` | `user_id`, `role_id` | → | `users`, `roles` | `id` | Role assignment (FK, many per user) |
| `role_permissions` | `role_id` | → | `roles` | `id` | Role permission IDs (FK) |
| `role_site_types` | `role_id` | → | `roles` | `id` | Role site-type scope (FK) |
| `shift_logs` | `analyst` | → | `users` | `username` | Author tracking |
| `shift_logs` | `author_role` | → | `roles` | `name` | Role attribution |
| `saved_reports` | `author` | → | `users` | `username` | Author tracking |
| `extracted_iocs` | `article_id` | → | `articles` | `id` | IOC-to-article link |
| `solarwinds_alerts` | `mapped_location` | → | `monitored_locations` | `name` | Alert-to-site mapping |
| `node_aliases` | `mapped_location_name` | → | `monitored_locations` | `name` | Node name resolution |
| `user_weather_prefs` | `username` | → | `users` | `username` | Per-user preferences |
| `timeline_events` | `source` | → | *(various)* | *(various)* | Event origin tracking |
| `monitored_location_contacts` | `monitored_location_id` | → | `monitored_locations` | `id` | Enforced FK; site reference contacts |
| `equipment` | `site_id` | → | `monitored_locations` | `id` | Enforced FK (`RESTRICT`); equipment at a site |
| `equipment` | `tech_id` | → | `personnel` | `id` | Enforced FK (`RESTRICT`); equipment held by a tech |
| `equipment` | `category` | → | `equipment_categories` | `key` | Enforced FK (`RESTRICT`); the item's equipment type |
| `personnel` | `site_id` | → | `monitored_locations` | `id` | Enforced FK (`RESTRICT`); tech's current site |
| `resource_site_statuses` | `site_id` | → | `monitored_locations` | `id` | Enforced FK (`CASCADE`); Resource Allocation status of a fiber site |

> `monitored_location_contacts.monitored_location_id` declares `ON DELETE CASCADE`; services also remove child rows explicitly. Site replace imports keep site IDs stable by name. Removing a site that `equipment` or `personnel` reference (by import or Danger Zone) first returns those rows to the Resource Management home base. Orphaned `extracted_iocs` are cleaned up by the hourly DB maintenance job.

---

## 2. Complete Table Reference

Column types/nullability in this reference describe the shared SQLite schema. Most column defaults are applied by the application (`contracts/column_defaults.json`, applied on EF saves), not as SQLite server defaults. The history of how the schema reached Alembic `20261125_0025` is cataloged in [Migration Compatibility](MIGRATION_COMPATIBILITY.md), which supersedes any shortened revision summary here.

The schema EF adopted is Alembic head `20261125_0025`; revisions `20261111_0012` and `20261116_0015` conditionally refresh unchanged Operational Email defaults, and `20261117_0016`–`20261117_0019` plus `20261120_0021` and `20261123_0023` update saved Operational Email template text. Revision `20261118_0020` adds the associated-circuit JSON column and defaults existing rows to an empty list; `20261120_0021` and `20261123_0023` preserve customized template text and add no schema objects. Revision `20261120_0022` adds nullable delivery-group ID/company fields to existing Operational Email rows; `20261125_0024` adds a false-default BCC-only snapshot flag; `20261125_0025` conditionally refreshes shipped follow-up, resolution, and ONPAGE wording without schema changes.

### 2.1 `users` — User Accounts

| Column | Type | Nullable | Default | Index | Constraints |
|---|---|---|---|---|---|
| `id` | Integer | NO | autoincrement | PK | PRIMARY KEY |
| `username` | String | YES | — | YES (unique) | UNIQUE |
| `password_hash` | String | YES | — | — | bcrypt hash |
| `session_token` | String | YES | NULL | YES | Legacy; no longer written or accepted for authentication (sessions live in `user_sessions`) |
| `full_name` | String | YES | NULL | — | Display name |
| `job_title` | String | YES | NULL | — | Role description |
| `contact_info` | String | YES | NULL | — | Email/phone |
| `default_shift` | String | YES | `"No Shift"` | — | Shift assignment |
| `theme` | String | YES | `"standard"` | — | User-selected UI theme |
| `clock_24h` | Boolean | NO | `0` | — | Starting status-bar clock format: 24-hour when true, 12-hour otherwise |
| `favorites` | Text | YES | — | — | JSON array of sidebar-starred views (`to`, `path`, `tab`); NULL or malformed reads as empty |
| `account_type` | String(20) | NO | `individual` | YES | `individual` or `display` |
| `email` | String(254) | YES | NULL | — | Optional; required for invitation-created individual accounts |
| `email_normalized` | String(254) | YES | NULL | Unique | Case-folded address; unique when present |
| `email_verified_at` | DateTime | YES | NULL | — | Only verified/approved emails are used for password reset |
| `is_active` | Boolean | NO | `True` | YES | Disabled accounts cannot authenticate |
| `created_at` | DateTime | NO | `utcnow` | — | Account creation time |
| `last_login_at` | DateTime | YES | NULL | YES | Last successful sign-in |
| `last_activity_at` | DateTime | YES | NULL | YES | Last authenticated activity; updated at most every five minutes |

### 2.2 `roles` — Role Definitions

| Column | Type | Nullable | Default | Index | Constraints |
|---|---|---|---|---|---|
| `id` | Integer | NO | autoincrement | PK | PRIMARY KEY |
| `name` | String | YES | — | YES (unique) | UNIQUE; no authorization meaning |

Grants live in `role_permissions` and `role_site_types`; assignments in `user_roles`. The legacy JSON grant columns and `users.role` were removed by `ConvertToRoleBasedAccess` (see [Migration Compatibility](MIGRATION_COMPATIBILITY.md#role-based-access-conversion)).

### 2.2a `role_permissions`, `role_site_types`, `user_roles` — Role-Based Access

| Table | Column | Type | Nullable | Constraints |
|---|---|---|---|---|
| `role_permissions` | `role_id` | Integer | NO | PK (with `permission_id`); FK → `roles.id` ON DELETE CASCADE |
| `role_permissions` | `permission_id` | VARCHAR(128) | NO | Catalog permission ID (for example `system.admin`); index `ix_role_permissions_permission_id` |
| `role_site_types` | `role_id` | Integer | NO | PK (with `site_type`); FK → `roles.id` ON DELETE CASCADE |
| `role_site_types` | `site_type` | VARCHAR | NO | Site type in the role's scope |
| `user_roles` | `user_id` | Integer | NO | PK (with `role_id`); FK → `users.id` ON DELETE CASCADE |
| `user_roles` | `role_id` | Integer | NO | FK → `roles.id` ON DELETE RESTRICT; index `ix_user_roles_role_id` |

A user's effective access is the union across their `user_roles`. Written by [`SqliteRoleDirectory`](src/NocIfc.Infrastructure/Persistence/Sqlite/SqliteRoleDirectory.md), [`SqliteUserAdminStore`](src/NocIfc.Infrastructure/Persistence/Sqlite/SqliteUserAdminStore.md), registration, and `DatabaseSeeder`; read by [`SqliteUserSessionResolver`](src/NocIfc.Infrastructure/Persistence/Sqlite/SqliteUserSessionResolver.md).

### 2.3 `saved_reports` — Report Library

| Column | Type | Nullable | Default | Index | Constraints |
|---|---|---|---|---|---|
| `id` | Integer | NO | autoincrement | PK | PRIMARY KEY |
| `title` | String | YES | — | YES | — |
| `author` | String | YES | — | — | username string |
| `content` | Text | YES | — | — | Full report body |
| `created_at` | DateTime | YES | `utcnow` | YES | — |

### 2.4 `feed_sources` — RSS Feed Registry

| Column | Type | Nullable | Default | Index | Constraints |
|---|---|---|---|---|---|
| `id` | Integer | NO | autoincrement | PK | PRIMARY KEY |
| `url` | String | YES | — | YES (unique) | UNIQUE |
| `name` | String | YES | — | — | Human-readable name |
| `is_active` | Boolean | YES | `True` | — | Enable/disable toggle |
| `reliability_tier` | Text | NO | `unknown` | — | `unknown`, `low`, `medium`, or `high`; unknown is neutral |

### 2.5 `keywords` — Scoring Keyword Dictionary

| Column | Type | Nullable | Default | Index | Constraints |
|---|---|---|---|---|---|
| `id` | Integer | NO | autoincrement | PK | PRIMARY KEY |
| `word` | String | YES | — | YES (unique) | UNIQUE |
| `weight` | Integer | YES | `10` | — | 0–100 scoring weight |

> **Critical:** Host-side bootstrap inserts missing default keywords but preserves existing weights. The C# runtime does not run a corpus-wide score recalculation during startup.

### 2.6 `system_config` — Singleton Configuration Store

| Column | Type | Nullable | Default | Index |
|---|---|---|---|---|
| `id` | Integer | NO | autoincrement | PK |
| `llm_endpoint` | String | YES | `"https://api.openai.com/v1"` | — |
| `llm_api_key` | String | YES | `""` | — |
| `llm_model_name` | String | YES | `"gpt-4o-mini"` | — |
| `llm_provider` | String(32) | NO | `"openai_compatible"` | — |
| `is_active` | Boolean | YES | `False` | — |
| `tech_stack` | Text | YES | `"SolarWinds, Cisco SD-WAN, Microsoft Office, Verizon, Cisco"` | — |
| `monitored_asns` | String | YES | `"AS701, AS7922, AS3356"` | — |
| `rolling_summary` | Text | YES | NULL | — |
| `rolling_summary_time` | DateTime | YES | NULL | — |
| `smtp_server` | String | YES | NULL | — |
| `smtp_port` | Integer | YES | `587` | — |
| `smtp_username` | String | YES | NULL | — |
| `smtp_password` | String | YES | NULL | — |
| `smtp_sender` | String | YES | NULL | — |
| `smtp_recipient` | String | YES | NULL | — |
| `smtp_enabled` | Boolean | YES | `False` | — |
| `baseline_override_cyber` | Float | YES | `0.0` | — |
| `baseline_override_phys` | Float | YES | `0.0` | — |
| `unified_brief` | Text | YES | NULL | — |
| `unified_brief_time` | DateTime | YES | NULL | — |
| `global_brief` | Text | YES | NULL | — |
| `global_brief_time` | DateTime | YES | NULL | — |
| `internal_brief` | Text | YES | NULL | — |
| `internal_brief_time` | DateTime | YES | NULL | — |
| `last_global_risk` | String | YES | NULL | — |
| `last_internal_risk` | String | YES | NULL | — |
| `last_risk_alert_time` | DateTime | YES | NULL | — |
| `sys_countermeasures` | Integer | YES | `3` | — |
| `net_countermeasures` | Integer | YES | `3` | — |
| `scoring_mode` | String | YES | `"auto"` | — |
| `cyber_criticality_override` | Integer | YES | `0` | — |
| `cyber_lethality_override` | Integer | YES | `0` | — |
| `physical_criticality_override` | Integer | YES | `0` | — |
| `physical_lethality_override` | Integer | YES | `0` | — |
| `internal_criticality_override` | Integer | YES | `0` | — |
| `internal_lethality_override` | Integer | YES | `0` | — |
| `global_risk_offset` | Integer | YES | `0` | — |
| `internal_risk_offset` | Integer | YES | `0` | — |
| `alerted_eq_ids` | Text | YES | `"[]"` | — |
| `alerted_wildfire_ids` | Text | YES | `"[]"` | — |
| `wildfire_proximity_state` | Text | YES | `"{}"` | — |
| `llm_context_window` | Integer | YES | `128000` | — |
| `llm_enable_thinking` | Boolean | YES | NULL | vLLM reasoning/thinking override; NULL leaves the provider default |
| `llm_regional_weather_brief_enable_thinking` | Boolean | YES | NULL | Regional Grid executive, selected-day, and hazard briefs; NULL inherits `llm_enable_thinking` |
| `llm_global_brief_enable_thinking` | Boolean | YES | NULL | Global Brief; NULL inherits `llm_enable_thinking` |
| `llm_unified_brief_enable_thinking` | Boolean | YES | NULL | Unified Brief; NULL inherits `llm_enable_thinking` |
| `llm_internal_brief_enable_thinking` | Boolean | YES | NULL | Internal Risk Brief; NULL inherits `llm_enable_thinking` |
| `llm_resource_brief_enable_thinking` | Boolean | YES | NULL | Resource Readiness Brief; NULL inherits `llm_enable_thinking` |
| `llm_infrastructure_stability_brief_enable_thinking` | Boolean | YES | NULL | Infrastructure Stability Brief; NULL inherits `llm_enable_thinking` |
| `public_app_url` | String | YES | `"http://localhost:8503"` | — |
| `risk_alert_recipients` | Text | YES | NULL | — | Database override; NULL uses `RISK_ALERT_RECIPIENTS` environment fallback |
| `remedyforce_ticket_email` | Text | YES | NULL | — | Database override; NULL uses `REMEDYFORCE_TICKET_EMAIL` |
| `noc_notify_email` | Text | YES | NULL | — | Database override; NULL uses `NOC_NOTIFY_EMAIL` |
| `noc_onpage_email` | Text | YES | NULL | — | Database override; NULL uses `NOC_ONPAGE_EMAIL` |
| `itnetwork_onpage_email` | Text | YES | NULL | — | Database override; NULL uses `ITNETWORK_ONPAGE_EMAIL` |
| `elastic_url` | Text | YES | NULL | — | Database override; NULL uses `ELASTIC_URL`; blank disables sync |
| `elastic_api_key` | Text | YES | NULL | — | Database override; NULL uses `ELASTIC_API_KEY`; not returned by the API |
| `elastic_verify_certs` | Boolean | YES | NULL | — | Database override; NULL uses `ELASTIC_VERIFY_CERTS` |
| `elastic_ca_certs` | Text | YES | NULL | — | Database override; NULL uses `ELASTIC_CA_CERTS` |
| `elastic_request_timeout` | Float | YES | NULL | — | Database override; NULL uses `ELASTIC_REQUEST_TIMEOUT` |
| `elastic_max_results` | Integer | YES | NULL | — | Database override; NULL uses `ELASTIC_MAX_RESULTS` |
| `crime_alert_sms` | Text | YES | NULL | — | Database override; NULL uses `CRIME_ALERT_SMS` |
| `crime_alert_email` | Text | YES | NULL | — | Database override; NULL uses `CRIME_ALERT_EMAIL` |
| `sap_status_feed_url` | Text | YES | NULL | — | Database override; NULL uses `SAP_STATUS_FEED_URL`. SAP tenant RSS/Atom status feed |
| `failed_login_alert_enabled` | Boolean | NO | `False` | — |
| `failed_login_alert_recipients` | Text | NO | `""` | — |
| `failed_login_alert_threshold` | Integer | NO | `5` | — |
| `failed_login_alert_window_minutes` | Integer | NO | `5` | — |
| `failed_login_alert_last_sent` | DateTime | YES | NULL | — |
| `permission_catalog_version` | Integer | NO | `0` | — | One-time permission grant migration version |
| `scheduler_revision` | Integer | NO | `0` | — | Incremented when a scheduler setting changes |
| `scheduler_applied_revision` | Integer | NO | `0` | — | Latest revision loaded by the scheduler worker |
| `resource_home_base_site_id` | Integer | YES | NULL | — | Resource Management home base (`monitored_locations.id`, logical reference with no FK); NULL means LR Campus. Reset to NULL when that site is removed. |
| `readiness_brief` | Text | YES | NULL | — | Latest Resource Allocation readiness brief (Markdown), written only by a successful generation |
| `readiness_brief_time` | DateTime | YES | NULL | — | When that brief was generated (UTC) |
| `gis_links_json` | Text | YES | NULL | — | Legacy GIS link settings; no longer used by the current Fiber Network Database panel |
| `gis_credential_json` | Text | YES | NULL | — | Legacy write-only GIS credential; no longer used by the current ICM data path |
| `fiber_network_database_config_json` | Text | YES | NULL | — | SQL Server hostname/IP/instance/optional catalog and SQL username; never includes the password |
| `fiber_network_database_password` | Text | YES | NULL | — | Write-only SQL password for the configured read-only login; stored like existing API keys (not field-encrypted), never returned or logged |
| `fiber_network_database_tables_json` | Text | YES | NULL | — | Point/cable schema/table names, mapped ICM columns, geometry/topology roles, and optional selected fields |
| `updated_at_utc` | DateTime | YES | NULL | — | Last Fiber Network Database, legacy GIS, or application-branding settings update time |
| `updated_by` | String | YES | NULL | — | Username that last changed Fiber Network Database, legacy GIS, or application-branding settings |
| `branding_settings_json` | Text | YES | NULL | — | JSON for organization/application branding, curated icons/labels/colors, dark-/light-background logos, favicon, and PDF cover/footer; each optional PNG/JPEG/WebP/SVG data URL is limited to 512 KiB decoded bytes |

> **Application convention:** Bootstrap inserts one `SystemConfig` row when the table is empty and application code normally reads the first row. The schema does not enforce singleton cardinality.

### 2.7 `shift_logs` — Shift Logbook

| Column | Type | Nullable | Default | Index | Constraints |
|---|---|---|---|---|---|
| `id` | Integer | NO | autoincrement | PK | PRIMARY KEY |
| `analyst` | String | YES | — | YES | username string |
| `author_role` | String | YES | — | YES | role string |
| `shift_date` | DateTime | YES | `utcnow` | YES | Date of shift |
| `shift_period` | String | YES | — | — | e.g. "Day", "Swing", "Night" |
| `content` | Text | YES | — | — | Log body |
| `created_at` | DateTime | YES | `utcnow` | — | Creation timestamp |
| `is_deleted` | Boolean | YES | `False` | YES | Soft delete flag |

### 2.8 `software_assets` — Software Asset Inventory

| Column | Type | Nullable | Default | Index | Constraints |
|---|---|---|---|---|---|
| `id` | Integer | NO | autoincrement | PK | PRIMARY KEY |
| `name` | String | YES | — | YES | Software name |
| `last_updated` | DateTime | YES | `utcnow` | — | Last CSV import |

### 2.9 `hardware_assets` — Hardware Asset Inventory (24 columns)

| Column | Type | Nullable | Default | Index |
|---|---|---|---|---|
| `id` | Integer | NO | autoincrement | PK |
| `ip_address` | String | NO | — | YES |
| `asset_name` | String | YES | — | YES |
| `host_type` | String | YES | — | — |
| `ip_addresses` | Text | YES | — | — |
| `operating_system` | String | YES | — | — |
| `os_architecture` | String | YES | — | — |
| `os_family` | String | YES | — | — |
| `os_product` | String | YES | — | — |
| `os_vendor` | String | YES | — | — |
| `os_version` | String | YES | — | — |
| `instances` | Integer | YES | `0` | — |
| `critical_instances` | Integer | YES | `0` | — |
| `severe_instances` | Integer | YES | `0` | — |
| `moderate_instances` | Integer | YES | `0` | — |
| `vulnerabilities` | Integer | YES | `0` | — |
| `critical_vulnerabilities` | Integer | YES | `0` | — |
| `severe_vulnerabilities` | Integer | YES | `0` | — |
| `moderate_vulnerabilities` | Integer | YES | `0` | — |
| `exploit_count` | Integer | YES | `0` | — |
| `malware_count` | Integer | YES | `0` | — |
| `raw_risk_score` | Float | YES | `0.0` | — |
| `risk_score` | Float | YES | `0.0` | — |
| `last_updated` | DateTime | YES | `utcnow` | — |

### 2.10 `internal_risk_snapshots` — Internal Risk Time Series

| Column | Type | Nullable | Default | Index | Constraints |
|---|---|---|---|---|---|
| `id` | Integer | NO | autoincrement | PK | PRIMARY KEY |
| `timestamp` | DateTime | YES | `utcnow` | — | Snapshot time |
| `score` | Float | YES | — | — | Composite risk score |
| `risk_level` | String | YES | — | — | GREEN/BLUE/YELLOW/ORANGE/RED |
| `total_assets` | Integer | YES | — | — | Asset count at snapshot |
| `total_osint_hits` | Integer | YES | — | — | OSINT match count |
| `critical_osint_hits` | Integer | YES | — | — | Critical OSINT count |
| `hw_data_json` | Text | YES | NULL | — | Serialized HW data |
| `sw_data_json` | Text | YES | NULL | — | Serialized SW data |
| `scoring_details_json` | Text | YES | NULL | — | Bounded CIS calculation inputs, mode/adjustments, article method version, and source freshness |

### 2.11 `articles` — Ingested Intelligence Articles

| Column | Type | Nullable | Default | Index | Constraints |
|---|---|---|---|---|---|
| `id` | Integer | NO | autoincrement | PK | PRIMARY KEY |
| `title` | String | YES | — | — | Headline |
| `link` | String | YES | — | YES (unique) | UNIQUE — dedup key |
| `summary` | Text | YES | — | — | Article summary |
| `published_date` | DateTime | YES | `utcnow` | YES | Feed pub date |
| `source` | String | YES | — | YES | Feed name |
| `score` | Float | YES | `0.0` | YES | Effective 0–100 priority score, including any manual boost |
| `score_base` | Float | YES | NULL | — | Automated contextual score before manual boost |
| `manual_score_boost` | Integer | NO | `0` | — | Operator-applied boost, 0–100; effective score is capped at 100 |
| `legacy_score` | Float | YES | NULL | — | Prior effective value preserved once before first rescore |
| `score_status` | Text | NO | `legacy` | — | `legacy`, `scored`, `uncertain`, or `unscored` |
| `score_method_version` | Integer | YES | NULL | — | Positive method version when scored |
| `score_assessed_at` | DateTime | YES | NULL | — | UTC assessment time |
| `score_details_json` | Text | YES | NULL | — | Bounded factors, confidence, source tier, publisher hosts, and method metadata (maximum 16 KiB) |
| `category` | String | YES | `"General"` | YES | Categorized label |
| `keywords_found` | JSON | YES | NULL | — | Matched keyword list |
| `is_bubbled` | Boolean | YES | `False` | — | Surface to dashboard |
| `story_group` | String | YES | NULL | — | Stable lowercase 64-hex event-group hash; null means ungrouped |
| `human_feedback` | Integer | YES | `0` | — | Retained legacy feedback value; no active behavior reads or writes it |
| `ai_bluf` | Text | YES | NULL | — | AI-generated BLUF |
| `is_pinned` | Boolean | YES | `False` | YES | Prevents auto-purge |
| `full_content` | Text | YES | NULL | — | Extracted article content |
| `ingested_at` | DateTime | YES | `utcnow` | YES | Ingestion timestamp |
| `enrichment_status` | String | YES | `"pending"` | YES | Enrichment state |
| `enrichment_attempts` | Integer | YES | `0` | — | Number of extraction attempts |
| `last_enrichment_error` | Text | YES | NULL | — | Latest extraction failure |
| `last_enriched_at` | DateTime | YES | NULL | — | Successful extraction time |

Priority bands are derived from the effective score: Low 0–39, Watch 40–49, High 50–79, and Critical 80–100. Legacy and unscored rows do not assert a new-method band. Contextual assessments explain relevance, severity/local impact, evidence strength, source quality, and freshness separately.

### `threat_source_sync_state` — Latest RSS/CISA/crime poll state

| Column | Type | Nullable | Default | Index | Constraints |
|---|---|---|---|---|---|
| `source_key` | Text | NO | — | PK | Unique, 1–128 characters; RSS keys use `rss:<feed_id>` |
| `source_kind` | Text | NO | — | — | `rss_feed`, `cisa_kev`, or `crime` |
| `last_attempt_at` | DateTime | NO | — | — | Latest completed or failed poll |
| `last_success_at` | DateTime | YES | NULL | — | Latest successful parse/persistence |
| `last_failure_kind` | Text | YES | NULL | — | `timeout`, `transport`, `http`, `parse`, or `provider`; no raw response/error body |
| `last_http_status` | Integer | YES | NULL | — | 100–599 when known |
| `last_duration_ms` | Integer | YES | NULL | — | Non-negative |
| `items_seen` | Integer | YES | NULL | — | Non-negative parsed count; zero is a successful empty poll |
| `items_added` | Integer | YES | NULL | — | Non-negative persisted count |

Freshness is derived at read time: a healthy empty poll is `empty`, a recent success followed by a failure is `degraded`, and a success older than twice the configured job interval is `stale`. The table stores the latest outcome only and has no article/CVE/crime foreign keys.

### 2.12 `extracted_iocs` — Indicators of Compromise

| Column | Type | Nullable | Default | Index | Constraints |
|---|---|---|---|---|---|
| `id` | Integer | NO | autoincrement | PK | PRIMARY KEY |
| `article_id` | Integer | YES | — | YES | Logical reference to `articles.id`; no SQL foreign key |
| `indicator_type` | String | YES | — | YES | IP/Domain/Hash/URL/CVE |
| `indicator_value` | String | YES | — | YES | The IOC string |
| `context` | Text | YES | NULL | — | Surrounding text |
| `detected_at` | DateTime | YES | `utcnow` | YES | Extraction timestamp |

### 2.13 `cve_items` — CISA KEV Catalog

| Column | Type | Nullable | Default | Index | Constraints |
|---|---|---|---|---|---|
| `id` | Integer | NO | autoincrement | PK | PRIMARY KEY |
| `cve_id` | String | YES | — | YES (unique) | UNIQUE |
| `vendor` | String | YES | — | YES | — |
| `product` | String | YES | — | YES | — |
| `vulnerability_name` | String | YES | — | — | — |
| `date_added` | DateTime | YES | — | YES | CISA date added |
| `description` | Text | YES | — | — | — |
| `required_action` | Text | YES | — | — | — |
| `due_date` | String | YES | — | — | Remediation deadline |

### 2.14 `elastic_events` — SIEM Telemetry Cache

| Column | Type | Nullable | Default | Index | Constraints |
|---|---|---|---|---|---|
| `id` | **String** | NO | — | PK | **String PK** (not Integer) |
| `timestamp` | DateTime | YES | — | YES | Event time |
| `index_name` | String | YES | — | — | ES index |
| `severity` | String | YES | — | YES | Critical/High/Medium/Low |
| `message` | String | YES | — | — | Event message |
| `source_ip` | String | YES | NULL | — | Source IP |
| `event_category` | String | YES | NULL | — | Event type |

### 2.15 `daily_briefings` — Generated Daily Reports

| Column | Type | Nullable | Default | Index | Constraints |
|---|---|---|---|---|---|
| `id` | Integer | NO | autoincrement | PK | PRIMARY KEY |
| `report_date` | DateTime | YES | — | YES (unique) | UNIQUE — one per day |
| `content` | Text | YES | — | — | Full briefing text |
| `created_at` | DateTime | YES | `utcnow` | — | Generation time |

### 2.16 `daily_threat_scores` — Threat Score Time Series

| Column | Type | Nullable | Default | Index | Constraints |
|---|---|---|---|---|---|
| `id` | Integer | NO | autoincrement | PK | PRIMARY KEY |
| `record_date` | DateTime | YES | — | YES (unique) | UNIQUE — one per day |
| `cyber_points` | Float | YES | `0.0` | — | Daily cyber score |
| `physical_points` | Float | YES | `0.0` | — | Daily physical score |
| `cyber_baseline` | Float | YES | `0.0` | — | Baseline reference |
| `physical_baseline` | Float | YES | `0.0` | — | Baseline reference |

### 2.16a `dashboard_metric_history` — Operational Metric Trend

The Global Dashboards Operational trendlines. The `dashboard_metric_history` Worker job samples the four Operational metrics every 15 minutes and raises the current hour's row to any higher value, so each row holds the hour's peak. The source rows behind those metrics are purged within days (or hours, for inactive hazards and resolved outages), so this history can only be kept going forward.

| Column | Type | Nullable | Default | Index | Constraints |
|---|---|---|---|---|---|
| `id` | Integer | NO | autoincrement | PK | PRIMARY KEY |
| `recorded_hour` | DateTime | NO | — | YES (unique) | UTC hour start; one row per hour |
| `rss_count` | Integer | NO | `0` | — | Highest high-threat (score ≥ 50) article count over the prior 24 hours |
| `cve_count` | Integer | NO | `0` | — | Highest count of KEVs with an open remediation due date |
| `hazard_count` | Integer | NO | `0` | — | Highest active regional hazard count (updated in the prior 24 hours) |
| `cloud_count` | Integer | NO | `0` | — | Highest unresolved cloud outage count (updated in the prior 24 hours) |

### 2.16b `infrastructure_stability` — SolarWinds Stability Imports

Hourly per-device availability imported from the SolarWinds "Stability over last 24 Hours" report on the Global Dashboards Infrastructure tab. Each row points at its device in `infrastructure_stability_devices`, so a node or interface name is stored once rather than on every hour. Each import upserts on (`device_id`, `sampled_at`), so overlapping reports do not duplicate hours, deletes metric-level rows (null `device_id`, from the report before it named devices) for hours that now have device rows, and deletes rows older than 90 days. The tab reads the last 30 days.

| Column | Type | Nullable | Default | Index | Constraints |
|---|---|---|---|---|---|
| `id` | Integer | NO | autoincrement | PK | PRIMARY KEY |
| `metric` | VARCHAR(32) | NO | — | — | `swf`, `gt`, `datacenter`, or `backbone` (also on the device; kept so hourly averages need no join and metric-level rows keep their metric) |
| `device_id` | Integer | YES | — | YES (unique with `sampled_at`) | FK `infrastructure_stability_devices.id`, ON DELETE CASCADE; null on metric-level rows imported before per-device reports |
| `sampled_at` | DateTime | NO | — | YES (unique with `device_id`; and alone) | UTC start of the report row's hour (the report's Central wall time converted) |
| `availability` | Float | NO | — | — | Percentage, 0–100 |
| `response_time_ms` | Float | YES | — | — | Average response time (ms); null when the report table has no such column |
| `packet_loss` | Float | YES | — | — | Packet loss percentage; null when absent |
| `percent_down` | Float | YES | — | — | Percent of the hour down; null when absent |

### 2.16b-1 `infrastructure_stability_devices` — Stability Report Devices

Each node or interface named in the stability report, once per metric. G&T and Data Center rows name a node (`Caption`); SWF and Network Backbone rows name an interface (`Full Name`, "Node - Interface · Description"), split into the three columns. `node` is the SolarWinds node caption, the same name `solarwinds_alerts.node_name` carries, so the lowest-availability devices take their AIOps site from the node's most recent mapped alert. Devices left without samples are deleted on import.

| Column | Type | Nullable | Default | Index | Constraints |
|---|---|---|---|---|---|
| `id` | Integer | NO | autoincrement | PK | PRIMARY KEY |
| `metric` | VARCHAR(32) | NO | — | YES (unique with `node`, `interface`) | Metric id |
| `node` | VARCHAR(255) | NO | — | YES (alone; unique with `metric`, `interface`) | SolarWinds node caption |
| `interface` | VARCHAR(255) | NO | — | YES (unique with `metric`, `node`) | Empty for node-level tables |
| `description` | VARCHAR(255) | NO | — | — | Interface description from the latest import; empty when none |

### 2.16c `infrastructure_change_requests` — Helix Change Calendar

The change requests from the last Helix change calendar imported on the Global Dashboards Infrastructure tab. Each import replaces the whole table in one transaction, so no history is kept.

| Column | Type | Nullable | Default | Index | Constraints |
|---|---|---|---|---|---|
| `id` | Integer | NO | autoincrement | PK | PRIMARY KEY; file order |
| `display_id` | VARCHAR(15) | NO | — | YES (unique) | `CRQ` followed by 12 digits |
| `summary` | Text | NO | — | — | Change title, at most 1,000 characters |
| `status` | VARCHAR(100) | NO | — | — | Helix ticket status (for example `Scheduled`) |
| `risk_level` | Integer | NO | — | — | Helix risk level 1–5 (1–2 Low, 3 Medium, 4–5 High) |
| `start_at` | DateTime | YES | — | — | Scheduled start, UTC (the export's Central wall time converted); null when the export has no Start date |
| `end_at` | DateTime | YES | — | — | Scheduled end, UTC; null when the export has no End date |
| `imported_at` | DateTime | NO | — | — | UTC time of the import; the same on every row |

### 2.16d `infrastructure_mops` — Intrusive MOPs

Intrusive Methods of Procedure that operators add on the Global Dashboards Infrastructure tab; the AI stability brief summarizes them. Rows are added and deleted individually (no edits); there is no retention.

| Column | Type | Nullable | Default | Index | Constraints |
|---|---|---|---|---|---|
| `id` | Integer | NO | autoincrement | PK | PRIMARY KEY |
| `work_orders` | VARCHAR(500) | NO | — | — | One or more work orders, as typed |
| `summary` | VARCHAR(1000) | NO | — | — | One-line summary of the work |
| `level` | VARCHAR(10) | NO | — | — | `Low`, `Medium`, or `High` |
| `mop_date` | Date | NO | — | YES | Central calendar date of the work, `yyyy-MM-dd` |
| `description` | Text | NO | — | — | At most 4,000 characters |
| `created_by` | VARCHAR(150) | NO | — | — | Username that added it |
| `created_at` | DateTime | NO | — | — | UTC time it was added |
| `source_email_id` | Integer | YES | — | UNIQUE | `operational_emails.id` of the Fiber Maintenance Notification it was added from (no foreign key); a notice is suggested and added once |

### 2.17 `regional_hazards` — NWS Alert Lifecycle

| Column | Type | Nullable | Default | Index | Constraints |
|---|---|---|---|---|---|
| `id` | Integer | NO | autoincrement | PK | PRIMARY KEY |
| `hazard_id` | String | YES | — | YES (unique) | UNIQUE — source ID |
| `hazard_type` | String | YES | — | — | Tornado/Flood/etc |
| `severity` | String | YES | — | — | — |
| `title` | String | YES | — | — | — |
| `description` | Text | YES | — | — | — |
| `location` | String | YES | — | — | Free-text location |
| `updated_at` | DateTime | YES | — | YES | Last payload content update |
| `last_seen_at` | DateTime | YES | NULL | YES | Last full NWS snapshot containing this alert |
| `status` | String(24) | NO | `unknown` | YES | `active`, `expired`, `cancelled`, `superseded`, `inactive`, or legacy `unknown` |
| `sent_at` | DateTime | YES | NULL | — | CAP message issuance time (UTC) |
| `effective_at` | DateTime | YES | NULL | — | CAP information effective time (UTC) |
| `onset_at` | DateTime | YES | NULL | — | Expected event onset (UTC) |
| `expires_at` | DateTime | YES | NULL | YES | CAP message expiry; active views stop using the alert at this time |
| `event_ending_at` | DateTime | YES | NULL | — | Expected event end; distinct from CAP expiry |
| `message_type` | String(16) | YES | NULL | — | CAP `Alert`, `Update`, or `Cancel` |
| `references_json` | JSON | YES | NULL | — | CAP identifiers superseded/cancelled by this message |
| `coverage_scope` | String(24) | YES | NULL | — | Arkansas or neighbor-border coverage bucket |
| `coverage_precision` | String(32) | YES | NULL | — | Alert geometry, county geocode, state fallback, or unresolved fallback |

### 2.18 `regional_outages` — Regional Utility Outages

| Column | Type | Nullable | Default | Index | Constraints |
|---|---|---|---|---|---|
| `id` | Integer | NO | autoincrement | PK | PRIMARY KEY |
| `outage_type` | String | YES | — | YES | Power/Telecom/etc |
| `provider` | String | YES | — | — | Utility name |
| `description` | Text | YES | — | — | — |
| `affected_area` | String | YES | — | — | Free-text |
| `lat` | Float | YES | NULL | — | — |
| `lon` | Float | YES | NULL | — | — |
| `radius_km` | Float | YES | `10.0` | — | Impact radius |
| `detected_at` | DateTime | YES | `utcnow` | — | — |
| `is_resolved` | Boolean | YES | `False` | YES | — |

### 2.19 `cloud_outages` — Cloud Provider Status

| Column | Type | Nullable | Default | Index | Constraints |
|---|---|---|---|---|---|
| `id` | Integer | NO | autoincrement | PK | PRIMARY KEY |
| `provider` | String | YES | — | YES | AWS/Azure/GCP/etc |
| `service` | String | YES | — | — | Service name |
| `title` | String | YES | — | — | — |
| `description` | Text | YES | — | — | — |
| `link` | String | YES | — | — | Status page URL |
| `is_resolved` | Boolean | YES | `False` | YES | — |
| `updated_at` | DateTime | YES | — | YES | — |
| `external_id` | String(255) | YES | NULL | Composite UNIQUE with `provider` | Stable source ID when the provider supplies one |
| `status_code` | String(64) | YES | NULL | — | Structured provider incident status, used for Microsoft 365 |
| `is_maintenance` | Boolean | NO | `False` | — | Provider maintenance notice, not an incident (`AddCloudMaintenanceWindow`) |
| `window_start` | DateTime | YES | NULL | — | Maintenance window start (UTC), when the notice states one |
| `window_end` | DateTime | YES | NULL | — | Maintenance window end (UTC); maintenance ended before the purge cutoff is deleted by the sync |

### 2.20 `bgp_anomalies` — BGP Hijack/Downtime Events

| Column | Type | Nullable | Default | Index | Constraints |
|---|---|---|---|---|---|
| `id` | Integer | NO | autoincrement | PK | PRIMARY KEY |
| `asn` | String | YES | — | YES | Autonomous system # |
| `event_type` | String | YES | — | — | Hijack/Outage/etc |
| `description` | Text | YES | — | — | — |
| `detected_at` | DateTime | YES | `utcnow` | — | — |
| `is_resolved` | Boolean | YES | `False` | YES | — |

### 2.21 `solarwinds_alerts` — NMS Alert Pipeline (25 columns)

| Column | Type | Nullable | Default | Index | Constraints |
|---|---|---|---|---|---|
| `id` | Integer | NO | autoincrement | PK | PRIMARY KEY |
| `event_type` | String | YES | — | YES | Alert type |
| `severity` | String | YES | — | — | P1–P5 / Critical |
| `node_name` | String | YES | — | YES | NMS node name |
| `ip_address` | String | YES | — | — | Node IP |
| `status` | String | YES | — | YES | Active/Resolved |
| `sw_timestamp` | String | YES | — | — | SolarWinds time (string) |
| `details` | Text | YES | — | — | Alert body |
| `node_link` | String | YES | — | — | NMS console URL |
| `raw_payload` | JSON | YES | NULL | — | Full webhook JSON |
| `mapped_location` | String | YES | NULL | YES | → `monitored_locations.name` |
| `received_at` | DateTime | YES | `utcnow` | YES | Ingestion time |
| `resolved_at` | DateTime | YES | NULL | YES | Resolution time |
| `is_dispatched` | Boolean | YES | `False` | YES | RCA ticket created |
| `is_ticketed` | Boolean | YES | `False` | YES | Email ticket sent |
| `is_correlated` | Boolean | YES | `False` | YES | AIOps engine matched |
| `needs_dispatch` | Boolean | NO | `False` | — | Operator-selected Needs Dispatch workflow state; added in revision `20261005_0003` |
| `ai_root_cause` | Text | YES | NULL | — | AI-generated RCA |
| `device_type` | String | YES | `"Unknown"` | YES | Router/Switch/etc |
| `event_category` | String | YES | `"Unknown"` | — | Category bucket |
| `acknowledged_by` | String | YES | NULL | — | User who acknowledged |
| `acknowledged_at` | DateTime | YES | NULL | — | — |
| `dispatched_by` | String | YES | NULL | — | User who dispatched |
| `dispatched_at` | DateTime | YES | NULL | — | — |
| `onpage_sent_at` | DateTime | YES | NULL | — | Successful page time for this active node incident; added in revision `20261013_0005` |

### 2.22 `timeline_events` — Unified Event Timeline

| Column | Type | Nullable | Default | Index | Constraints |
|---|---|---|---|---|---|
| `id` | Integer | NO | autoincrement | PK | PRIMARY KEY |
| `timestamp` | DateTime | YES | `utcnow` | YES | — |
| `source` | String | YES | — | YES | Origin system |
| `event_type` | String | YES | — | YES | Event classification |
| `message` | String | YES | — | — | Human-readable message |
| `site_name` | String(255) | YES | NULL | YES | Structured site scope for AIOps event filtering |

### 2.23 `monitored_locations` — Facility/Site Registry (18 columns)

| Column | Type | Nullable | Default | Index | Constraints |
|---|---|---|---|---|---|
| `id` | Integer | NO | autoincrement | PK | PRIMARY KEY |
| `name` | String | YES | — | YES (unique) | UNIQUE — site identifier |
| `lat` | Float | YES | — | — | Latitude |
| `lon` | Float | YES | — | — | Longitude |
| `loc_type` | String | YES | `"General"` | YES | Site type |
| `district` | String | YES | `"Central"` | YES | Operational district |
| `priority` | String | YES | `"P3-Moderate"` | YES | P1-Critical … P5-Planning |
| `current_spc_risk` | String | YES | `"None"` | — | SPC outlook risk |
| `last_updated` | DateTime | YES | `utcnow` | — | — |
| `under_maintenance` | Boolean | YES | `False` | — | Maintenance flag |
| `maintenance_etr` | DateTime | YES | NULL | — | Estimated time to restore |
| `maintenance_reason` | Text | YES | NULL | — | — |
| `last_auto_ticket` | DateTime | YES | NULL | — | Last auto-generated ticket |
| `last_escalation_ticket` | DateTime | YES | NULL | — | Last successful escalation page; one-hour site cooldown anchor |
| `last_auto_dispatch` | DateTime | YES | NULL | — | Last auto dispatch |
| `last_escalation_dispatch` | DateTime | YES | NULL | — | Last escalation dispatch |
| `status_modified_by` | String | YES | NULL | — | Last user to modify status |
| `status_modified_at` | DateTime | YES | NULL | — | Status change timestamp |

### 2.24 `crime_incidents` — Perimeter Crime Feed

| Column | Type | Nullable | Default | Index | Constraints |
|---|---|---|---|---|---|
| `id` | **String** | NO | — | PK | **String PK** (external ID) |
| `category` | String | YES | — | — | Crime type |
| `raw_title` | String | YES | — | — | Original incident title |
| `timestamp` | DateTime | YES | — | YES | Incident time |
| `distance_miles` | Float | YES | — | — | Distance from HQ |
| `severity` | String | YES | — | — | — |
| `lat` | Float | YES | — | — | — |
| `lon` | Float | YES | — | — | — |
| `is_alert_dispatched` | Boolean | YES | `False` | YES | Alert sent |

### 2.25 `geojson_cache` — GeoJSON Layer Cache

| Column | Type | Nullable | Default | Index | Constraints |
|---|---|---|---|---|---|
| `feed_name` | **String** | NO | — | PK | **String PK** — no Integer id |
| `data` | JSON | YES | — | — | GeoJSON FeatureCollection |
| `updated_at` | DateTime | YES | `utcnow` | — | Last payload content update |
| `last_attempt_at` | DateTime | YES | NULL | — | Last provider request start |
| `last_success_at` | DateTime | YES | NULL | — | Last successful response or validated 304 |
| `last_error` | Text | YES | NULL | — | Most recent provider failure; last-good data is retained |
| `last_http_status` | Integer | YES | NULL | — | Most recent response status |
| `last_duration_ms` | Integer | YES | NULL | — | Request duration |
| `retry_after_at` | DateTime | YES | NULL | — | Provider-requested earliest retry time |
| `etag` | String(512) | YES | NULL | — | NWS conditional request validator |
| `last_modified` | String(128) | YES | NULL | — | NWS conditional request validator |
| `feature_count` | Integer | YES | NULL | — | Cached feature count without loading full JSON |
| `coverage_summary` | JSON | YES | NULL | — | Border-filter precision/counts for NWS and USGS feeds |

### 2.26 `node_aliases` — Node Name → Site Mapping

| Column | Type | Nullable | Default | Index | Constraints |
|---|---|---|---|---|---|
| `id` | Integer | NO | autoincrement | PK | PRIMARY KEY |
| `node_pattern` | String | YES | — | YES | Regex/glob pattern |
| `mapped_location_name` | String | YES | — | — | Logical reference to `monitored_locations.name` |
| `confidence_score` | Float | YES | `0.0` | — | Mapping confidence |
| `is_verified` | Boolean | YES | `False` | — | Manual verification |

### 2.27 `user_weather_prefs` — User Weather Alert Preferences

| Column | Type | Nullable | Default | Index | Constraints |
|---|---|---|---|---|---|
| `id` | Integer | NO | autoincrement | PK | PRIMARY KEY |
| `username` | String | YES | — | YES | Logical reference to `users.username` |
| `alert_type` | String | YES | — | — | Weather alert type |

### 2.28 `failed_login_attempts` — Short-Lived Authentication Alert Evidence

| Column | Type | Nullable | Default | Index | Constraints |
|---|---|---|---|---|---|
| `id` | Integer | NO | autoincrement | PK | PRIMARY KEY |
| `username` | String(128) | NO | — | — | Sanitized submitted username |
| `source_ip` | String(64) | YES | NULL | — | Client IP when available |
| `attempted_at` | DateTime | NO | `utcnow` | YES | Failed login time; rows retained for at most 24 hours |

### 2.29 `user_sessions` — Independently Revocable Sessions

Stores the SHA-256 hash of one session token (32 random bytes, never stored raw) and its creation timestamp per browser/device. Sessions are valid for 24 hours from `created_at`; they are deleted on logout, reset, role change, administrator revocation, or by database maintenance once expired; durable sign-in/activity timestamps live on `users`.

| Column | Type | Nullable | Default | Index / constraint |
|---|---|---|---|---|
| `id` | Integer | NO | autoincrement | Primary key |
| `user_id` | Integer | NO | — | Index; FK to `users.id` |
| `token` | String | NO | — | Unique index; lowercase hex SHA-256 of the session token |
| `created_at` | DateTime | NO | `utcnow` | — |

### 2.30 `registration_invites` — Email-Bound Individual Invitations

Stores a hashed single-use token, required invitation email and normalized email, assigned role, creator, expiry, use time, and nullable `revoked_at`. Legacy invitations without email are invalidated during migration. A restore marks pending links revoked without deleting invitation history.

| Column | Type | Nullable | Default | Index / constraint |
|---|---|---|---|---|
| `id` | Integer | NO | autoincrement | Primary key |
| `username` | String | NO | — | Index |
| `role` | String | NO | `analyst` | — |
| `token_hash` | String | NO | — | Unique index |
| `created_by` | String | NO | — | — |
| `created_at` | DateTime | NO | `utcnow` | — |
| `expires_at` | DateTime | NO | — | Index |
| `used_at` | DateTime | YES | NULL | — |
| `revoked_at` | DateTime | YES | NULL | Added by revision `20261002_0002` |
| `email` | String(254) | NO | — | — |
| `email_normalized` | String(254) | NO | — | Index |
| `account_type` | String(20) | NO | `individual` | — |

### 2.31 `email_change_requests` — Approved Recovery-Email Changes

Stores the requested address, normalized address, review status/reviewer/reason, and a hashed verification token. The current approved address is unchanged until approval and mailbox verification complete.

| Column | Type | Nullable | Default | Index / constraint |
|---|---|---|---|---|
| `id` | Integer | NO | autoincrement | Primary key |
| `user_id` | Integer | NO | — | Index; FK to `users.id` |
| `requested_email` | String(254) | NO | — | — |
| `requested_email_normalized` | String(254) | NO | — | Index |
| `status` | String(32) | NO | `pending_review` | Index |
| `requested_at` | DateTime | NO | `utcnow` | Index |
| `reviewed_by_id` | Integer | YES | NULL | FK to `users.id` |
| `reviewed_at` | DateTime | YES | NULL | — |
| `decision_reason` | Text | YES | NULL | — |
| `verification_token_hash` | String(64) | YES | NULL | Unique index |
| `verification_expires_at` | DateTime | YES | NULL | — |
| `verified_at` | DateTime | YES | NULL | — |

### 2.32 `password_reset_requests` — Administrator-Reviewed Recovery Requests

Stores a matched user (when found), a hashed submitted identifier, requester IP, request status, reviewer, and decision reason. Unmatched requests support rate limiting but are excluded from the administrator review queue.

| Column | Type | Nullable | Default | Index / constraint |
|---|---|---|---|---|
| `id` | Integer | NO | autoincrement | Primary key |
| `user_id` | Integer | YES | NULL | Index; FK to `users.id` |
| `identifier_hash` | String(64) | NO | — | Index |
| `requester_ip` | String(64) | YES | NULL | Index |
| `status` | String(32) | NO | `pending_review` | Index |
| `requested_at` | DateTime | NO | `utcnow` | Index |
| `reviewed_by_id` | Integer | YES | NULL | FK to `users.id` |
| `reviewed_at` | DateTime | YES | NULL | — |
| `decision_reason` | Text | YES | NULL | — |
| `reset_email_sent_at` | DateTime | YES | NULL | — |

### 2.33 `password_reset_tokens` — Single-Use Password Reset Links

Stores only a hash of the random reset token, its approved request/user, creation time, expiration, and use time. Raw reset tokens are sent only by email after approval.

| Column | Type | Nullable | Default | Index / constraint |
|---|---|---|---|---|
| `id` | Integer | NO | autoincrement | Primary key |
| `request_id` | Integer | NO | — | Index; FK to `password_reset_requests.id` |
| `user_id` | Integer | NO | — | Index; FK to `users.id` |
| `token_hash` | String(64) | NO | — | Unique index |
| `created_at` | DateTime | NO | `utcnow` | — |
| `expires_at` | DateTime | NO | — | Index |
| `used_at` | DateTime | YES | NULL | — |

### 2.34 `account_audit_events` — Account and Security Audit Trail

Stores actor, affected account, event type, structured details, and timestamp for account and resource changes, settings/email operations, recovery decisions, and page/sub-tab views. Page views identify the authorized page, route, and selected tab in `event_detail`; all history is retained and read through the permission-gated Audit Log endpoint.

| Column | Type | Nullable | Default | Index / constraint |
|---|---|---|---|---|
| `id` | Integer | NO | autoincrement | Primary key |
| `actor_user_id` | Integer | YES | NULL | Index; FK to `users.id` |
| `subject_user_id` | Integer | YES | NULL | Index; FK to `users.id` |
| `event_type` | String(64) | NO | — | Index |
| `event_detail` | JSON | NO | `dict` | — |
| `created_at` | DateTime | NO | `utcnow` | Index |

### 2.35 `scheduler_job_config` — Persisted Job Schedules

Stores the registered job key, validated interval/daily/weekly schedule fields, enabled state, timezone, updater, and timestamp. `system_config.scheduler_revision` notifies the worker to reload schedules.

| Column | Type | Nullable | Default | Index / constraint |
|---|---|---|---|---|
| `id` | Integer | NO | autoincrement | Primary key |
| `job_key` | String(80) | NO | — | Unique index |
| `schedule_type` | String(16) | NO | `interval` | — |
| `every_value` | Integer | YES | NULL | — |
| `unit` | String(16) | YES | NULL | — |
| `run_at` | String(5) | YES | NULL | — |
| `weekday` | String(12) | YES | NULL | — |
| `timezone` | String(64) | NO | `America/Chicago` | — |
| `enabled` | Boolean | NO | `True` | — |
| `updated_by` | String(128) | YES | NULL | — |
| `updated_at` | DateTime | NO | `utcnow` | — |

### 2.36 `monitored_location_contacts` — Monitored Site Reference Contacts (6 columns)

Stores optional contact details separately from general site payloads. Contact values are administrator-managed and are included as reference text in automatic ONPAGE email bodies; contact email addresses are never used as recipients.

| Column | Type | Nullable | Default | Index / constraint |
|---|---|---|---|---|
| `id` | Integer | NO | autoincrement | Primary key |
| `monitored_location_id` | Integer | NO | — | Index; FK to `monitored_locations.id`, declared `ON DELETE CASCADE` |
| `name` | String(128) | YES | NULL | Optional display name |
| `phone` | String(64) | YES | NULL | Optional phone number and extension |
| `email` | String(254) | YES | NULL | Optional single email address |
| `sort_order` | Integer | NO | `0` (server) | Contact order within the site |

### 2.37 `operational_email_templates` — Shared Operational Email Defaults (12 columns)

Stores administrator-managed defaults for the nine operational email templates. Message-specific edits are captured on each email record and do not modify this table.

| Column | Type | Nullable | Default | Index / constraint |
|---|---|---|---|---|
| `id` | Integer | NO | autoincrement | Primary key |
| `template_key` | String(64) | NO | — | Unique; indexed |
| `label` | String(128) | NO | — | Template display label |
| `description` | Text | NO | `""` | Help text |
| `default_subject` | String(500) | NO | — | Shared subject with supported placeholders |
| `default_body` | Text | NO | — | Shared plain-text body with supported placeholders |
| `default_to` | Text | NO | `""` | Default To recipients |
| `default_cc` | Text | NO | `""` | Default Cc recipients |
| `default_bcc` | Text | NO | `""` | Default hidden Bcc recipients for any template |
| `updated_by_user_id` | Integer | YES | NULL | FK to `users.id` |
| `created_at` | DateTime | NO | `utcnow` | Creation time |
| `updated_at` | DateTime | NO | `utcnow` | Last template-default edit |

### 2.38 `operational_email_signatures` — Shared Email Signatures (9 columns)

Stores administrator-managed plain-text signatures. Deactivation preserves historical references; at most one active signature is designated as the default.

| Column | Type | Nullable | Default | Index / constraint |
|---|---|---|---|---|
| `id` | Integer | NO | autoincrement | Primary key; indexed |
| `name` | String(100) | NO | — | Unique; indexed |
| `content` | Text | NO | — | Plain-text signature content |
| `is_active` | Boolean | NO | `true` (client default) | Indexed; available to page users when active |
| `is_default` | Boolean | NO | `false` (client default) | Indexed; only one active row is default |
| `created_by_user_id` | Integer | YES | NULL | FK to `users.id` |
| `updated_by_user_id` | Integer | YES | NULL | FK to `users.id` |
| `created_at` | DateTime | NO | `utcnow` | Creation time |
| `updated_at` | DateTime | NO | `utcnow` | Last signature edit |

### 2.39 `operational_emails` — Composed Messages and Persistent Schedules (28 columns)

Stores a message/signature snapshot, one-time or recurring schedule definition, delivery status, and an optional parent link for maintenance close-out or fiber-outage follow-up/resolution. Recurring sends retain one parent schedule row and create a delivery row for each occurrence. Morning Report refreshes its source body at send time; each delivery row captures the exact body delivered.

| Column | Type | Nullable | Default | Index / constraint |
|---|---|---|---|---|
| `id` | Integer | NO | autoincrement | Primary key |
| `template_key` | String(64) | NO | — | Indexed template key |
| `created_by_user_id` | Integer | YES | NULL | Indexed FK to `users.id` |
| `signature_id` | Integer | YES | NULL | Indexed FK to `operational_email_signatures.id` |
| `signature_name` | String(100) | YES | NULL | Selected-name snapshot |
| `signature_content` | Text | YES | NULL | Selected-content snapshot for scheduled/live-source delivery |
| `parent_email_id` | Integer | YES | NULL | Indexed self-reference for maintenance/fiber follow-ups |
| `group_id` | String(36) | YES | NULL | Indexed fan-out group for one master source selection |
| `group_company` | String(200) | YES | NULL | Company matched to this message in a fan-out group |
| `bcc_copy_only` | Boolean | NO | `false` | BCC-only copy whose circuit details are rendered for its recipients |
| `subject` | String(500) | NO | — | Rendered subject snapshot |
| `body` | Text | NO | — | Rendered plain-text body snapshot |
| `fields_json` | JSON | NO | `{}` | Template form values |
| `to_recipients` | JSON | NO | `[]` | To recipient snapshot |
| `cc_recipients` | JSON | NO | `[]` | Cc recipient snapshot |
| `bcc_recipients` | JSON | NO | `[]` | Hidden Bcc recipient snapshot |
| `schedule_type` | String(16) | NO | `"immediate"` | `immediate`, `once`, `daily`, or `weekly`; indexed |
| `timezone` | String(64) | NO | `"America/Chicago"` | Schedule wall-clock timezone |
| `scheduled_at` | DateTime | YES | NULL | One-time send instant in UTC |
| `recurrence_time` | String(5) | YES | NULL | Central wall-clock `HH:MM` |
| `recurrence_weekday` | Integer | YES | NULL | Weekly day, Monday `0` through Sunday `6` |
| `next_run_at` | DateTime | YES | NULL | Indexed due instant in UTC |
| `processing_started_at` | DateTime | YES | NULL | Worker claim timestamp |
| `status` | String(24) | NO | `"sending"` | Indexed delivery/schedule state |
| `last_sent_at` | DateTime | YES | NULL | Last successful delivery time |
| `last_error` | Text | YES | NULL | Most recent send failure, when present |
| `created_at` | DateTime | NO | `utcnow` | Indexed creation time |
| `updated_at` | DateTime | NO | `utcnow` | Last status change |

### 2.40 `operational_email_attachments` — Persisted Email Files (6 columns)

Stores bounded attachment bytes with the message snapshot so scheduled sends survive process restarts and full SQLite backups.

| Column | Type | Nullable | Default | Index / constraint |
|---|---|---|---|---|
| `id` | Integer | NO | autoincrement | Primary key |
| `operational_email_id` | Integer | NO | — | Indexed FK to `operational_emails.id`, `ON DELETE CASCADE` |
| `filename` | String(120) | NO | — | Sanitized basename |
| `content_type` | String(100) | NO | `"application/octet-stream"` | Validated MIME type |
| `content` | LargeBinary | NO | — | Raw attachment bytes |
| `size_bytes` | Integer | NO | — | Decoded file size |

### 2.41 `operational_email_deliveries` — SMTP Attempt History (17 columns)

Stores an immutable recipient/content/signature snapshot and the result of each SMTP attempt, including each occurrence of a recurring schedule.

| Column | Type | Nullable | Default | Index / constraint |
|---|---|---|---|---|
| `id` | Integer | NO | autoincrement | Primary key |
| `operational_email_id` | Integer | NO | — | Indexed FK to `operational_emails.id`, `ON DELETE CASCADE` |
| `status` | String(16) | NO | — | Indexed `sending`, `sent`, or `failed` state |
| `smtp_provider` | String(16) | YES | NULL | Sender profile used for the attempt; new rows are always `smtp`, and `gmail` remains only on deliveries sent before the Gmail sender was removed |
| `sender_address` | String(254) | YES | NULL | Global configured From address at send time |
| `signature_id` | Integer | YES | NULL | Indexed FK to selected signature, when present |
| `signature_name` | String(100) | YES | NULL | Signature-name snapshot for this delivery |
| `to_recipients` | JSON | NO | `[]` | To recipient snapshot |
| `cc_recipients` | JSON | NO | `[]` | Cc recipient snapshot |
| `bcc_recipients` | JSON | NO | `[]` | Bcc recipient snapshot |
| `subject` | String(500) | NO | — | Subject sent to SMTP |
| `body` | Text | NO | — | Message body sent to SMTP |
| `fields_json` | JSON | NO | `{}` | Template form values used for this attempt |
| `attachment_names` | JSON | NO | `[]` | Attached file-name snapshot |
| `attempted_at` | DateTime | NO | `utcnow` | Indexed attempt start time |
| `sent_at` | DateTime | YES | NULL | Indexed successful send time |
| `error_message` | Text | YES | NULL | SMTP/validation failure detail |

### 2.42 `fiber_email_contacts` — Fiber Email Directory (6 columns)

Stores ordered Fiber company contacts maintained through Settings & Admin.

| Column | Type | Nullable | Default | Index / constraint |
|---|---|---|---|---|
| `id` | Integer | NO | autoincrement | Primary key; indexed |
| `name` | String(128) | NO | — | Contact name |
| `company` | String(200) | NO | — | Provider/company |
| `email` | String(254) | NO | — | One validated email address |
| `phone` | String(64) | YES | NULL | Optional validated phone/extension |
| `sort_order` | Integer | NO | `0` (server) | Directory display order |

### 2.43 `onpage_email_contacts` — ONPAGE Department Directory (4 columns)

Stores ordered department-to-email reference rows for ONPAGE operations.

| Column | Type | Nullable | Default | Index / constraint |
|---|---|---|---|---|
| `id` | Integer | NO | autoincrement | Primary key; indexed |
| `department` | String(128) | NO | — | Department name |
| `email` | String(254) | NO | — | One validated email address |
| `sort_order` | Integer | NO | `0` (server) | Directory display order |

### 2.44 `network_order_circuits` — Circuit and Network-Order References (7 columns)

Stores ordered circuit/network-order IDs, their A/Z endpoints and company, plus reciprocal associations to other circuit IDs.

| Column | Type | Nullable | Default | Index / constraint |
|---|---|---|---|---|
| `id` | Integer | NO | autoincrement | Primary key; indexed |
| `a_location` | String(250) | NO | — | A endpoint/location |
| `z_location` | String(250) | NO | — | Z endpoint/location |
| `circuit_network_order_id` | String(200) | NO | — | Circuit or network order identifier |
| `company` | String(200) | NO | — | Provider/company |
| `associated_circuit_network_order_ids` | JSON | NO | `[]` (server) | Reciprocal associated circuit IDs |
| `sort_order` | Integer | NO | `0` (server) | Directory display order |

### 2.45 `microsoft_365_status_state` — Public Status Feed Freshness (6 columns)

Stores the latest poll outcome for Microsoft's public service-health feed. Last-good incident rows remain in `cloud_outages` when a later poll fails.

| Column | Type | Nullable | Default | Index / constraint |
|---|---|---|---|---|
| `id` | Integer | NO | — | Primary key; singleton row ID is `1` |
| `last_attempt_at` | DateTime | YES | NULL | Most recent fetch attempt |
| `last_success_at` | DateTime | YES | NULL | Most recent successful parse |
| `last_duration_ms` | Integer | YES | NULL | Poll duration in milliseconds |
| `last_http_status` | Integer | YES | NULL | Most recent HTTP status |
| `last_error` | String(500) | YES | NULL | Sanitized fetch/parse error |

### 2.46 `personnel` — Field Technicians (11 columns)

Resource Management technician records. Techs are not user accounts: there is no login and no link to `users`. `off_duty_until` stores the optional scheduled return instant in UTC; a Worker job returns a due OFF_DUTY tech to AVAILABLE and writes a system `resource_personnel_off_duty_expired` audit event. Written by [`SqliteResourceStore`](src/NocIfc.Infrastructure/Persistence/Sqlite/SqliteResourceStore.md); every create/update/delete also writes an `account_audit_events` row (`resource_personnel_*`) with before/after values.

| Column | Type | Nullable | Default | Index / constraint |
|---|---|---|---|---|
| `id` | Integer | NO | autoincrement (`AUTOINCREMENT`) | Primary key |
| `name` | String(128) | NO | — | — |
| `email` | String(254) | YES | NULL | Single email address; the app requires email or phone |
| `phone` | String(64) | YES | NULL | Phone number with optional extension |
| `status` | String(16) | NO | — | CHECK: `AVAILABLE`, `EN_ROUTE`, `COMMITTED`, `OFF_DUTY` |
| `site_kind` | String(16) | NO | `CAMPUS` (app) | CHECK: `CAMPUS`, `SITE`, or `REMOTE` — the tech's associated location, independent of status |
| `site_id` | Integer | YES | NULL | Index; FK to `monitored_locations.id` `ON DELETE RESTRICT`; CHECK: set exactly when `site_kind = 'SITE'`; null for `CAMPUS`/`REMOTE` |
| `off_duty_until` | DateTime | YES | NULL | Scheduled OFF_DUTY end; stored as a UTC instant, null for indefinite/non-OFF_DUTY |
| `created_at` | DateTime | NO | `utcnow` (app) | — |
| `updated_at` | DateTime | NO | `utcnow` (app, also on update) | — |
| `updated_by` | String | YES | NULL | Username of the administrator who made the last change |

### 2.47 `equipment` — Tracked Equipment (13 columns)

Resource Management equipment. The location is one of four kinds; equipment held by a tech stores only `tech_id`, and the tech's current site is joined in when it is read, so nothing needs updating when a tech moves. Every write also records a `resource_equipment_*` audit event.

| Column | Type | Nullable | Default | Index / constraint |
|---|---|---|---|---|
| `id` | Integer | NO | autoincrement (`AUTOINCREMENT`) | Primary key |
| `name` | String(128) | NO | — | — |
| `category` | String(32) | NO | — | Index; FK to `equipment_categories.key` `ON DELETE RESTRICT` (replaced the old CHECK on three fixed types) |
| `status` | String(16) | NO | — | CHECK: `READY`, `DEPLOYED`, `MAINTENANCE`, `FAILED`, `UNAVAILABLE` (`NOT_READY` was removed by `RemoveEquipmentNotReady`; `FAILED`/`UNAVAILABLE` added by `AddEquipmentFailedUnavailable`) |
| `status_description` | Text | NO | — | Reason for the status; empty string allowed for `READY` |
| `location_kind` | String(16) | NO | `CAMPUS` (app) | CHECK: `CAMPUS` (the home base, see `system_config.resource_home_base_site_id`), `SITE`, `TECH`, `OFFSITE` |
| `site_id` | Integer | YES | NULL | Index; FK to `monitored_locations.id` `ON DELETE RESTRICT`; set exactly when `location_kind = 'SITE'` |
| `tech_id` | Integer | YES | NULL | Index; FK to `personnel.id` `ON DELETE RESTRICT`; set exactly when `location_kind = 'TECH'` |
| `offsite_custodian` | String(255) | YES | NULL | Who controls it; set exactly when `location_kind = 'OFFSITE'` |
| `is_permanent` | Boolean | NO | `0` (server) | Permanently installed at its site; CHECK: only when `location_kind = 'SITE'` |
| `created_at` | DateTime | NO | `utcnow` (app) | — |
| `updated_at` | DateTime | NO | `utcnow` (app, also on update) | — |
| `updated_by` | String | YES | NULL | Username of the administrator who made the last change |

Table CHECK constraints repeat the [`ResourceCommands`](src/NocIfc.Application/Features/Resources/ResourceCommands.md) rules: `MAINTENANCE` requires `CAMPUS` or `OFFSITE` or a permanent install, `DEPLOYED` requires `SITE` or `TECH`, `UNAVAILABLE` requires `OFFSITE` (`ck_equipment_unavailable_location`), and `READY` and `FAILED` are allowed anywhere. When a tech or site is deleted, equipment pointing at it returns to `CAMPUS` (deployed items go into `MAINTENANCE`).

### 2.48 `equipment_categories` — Equipment Types (3 columns)

Administrator-managed Resource Allocation equipment types (Administration → Resource Allocation → Equipment types). `AddEquipmentCategories` seeds `MOBILE_GENERATOR`, `STATIC_GENERATOR`, and `REPLACEMENT_EQUIPMENT`. Written by [`SqliteResourceStore`](src/NocIfc.Infrastructure/Persistence/Sqlite/SqliteResourceStore.md) with `resource_equipment_category_*` audit events.

| Column | Type | Nullable | Default | Notes |
|---|---|---|---|---|
| `key` | String(32) | NO | — | PK; derived from the first label, never changes; `equipment.category` references it |
| `label` | String(64) | NO | — | Display name; unique in any case (enforced by the store) |
| `sort_order` | Integer | NO | — | List order; new types go last |

### 2.49 `resource_site_statuses` — Resource Allocation Site Status (5 columns)

The operator's Resource Allocation status and comment for a fiber site; no row means `GOOD`. It is deliberately separate from AIOps: AIOps alerts, priorities, and maintenance never write or read it, and Resource Allocation never reads AIOps health. The status a site shows is the more severe of this and the status its equipment implies, which is derived on every read and never stored (see [`ResourceRules`](src/NocIfc.Domain/Resources/ResourceEntries.md#resourcerules)). Only operators write rows, through [`SqliteResourceStore`](src/NocIfc.Infrastructure/Persistence/Sqlite/SqliteResourceStore.md), each with a `resource_site_status_updated` audit event.

| Column | Type | Nullable | Default | Notes |
|---|---|---|---|---|
| `site_id` | Integer | NO | — | PK; FK to `monitored_locations.id` `ON DELETE CASCADE` (site imports and Danger Zone clears also delete it explicitly) |
| `status` | String(16) | NO | — | CHECK: `DOWN` (red), `GOOD` (green), `DEGRADED` (yellow, site degraded) |
| `note` | String(500) | YES | NULL | Operator's optional comment, such as a cause outside our equipment |
| `updated_at` | DateTime | NO | — | Last change (UTC) |
| `updated_by` | String | YES | NULL | Username of the user who set it |

### 2.50 `fiber_incidents` — Fiber Incident Lifecycle (23 columns)

Incident root with original A/Z locations and splice endpoints, current lifecycle/route state, closure brief/reason, and actor timestamps. Written transactionally by [`SqliteFiberIncidentStore`](src/NocIfc.Infrastructure/Persistence/Sqlite/SqliteFiberIncidentStore.md).

| Column | Type | Nullable | Default | Notes |
|---|---|---|---|---|
| `id` | Integer | NO | Auto | Primary key |
| `status` | String(16) | NO | — | `ACTIVE` or `CLOSED`; indexed |
| `started_at_utc` | DateTime | NO | — | Operator-supplied UTC start time; indexed |
| `a_location`, `z_location` | String(255) | NO | — | Original endpoint descriptions |
| `start_splice_id`, `end_splice_id` | String(128) | NO | — | Original source splice identifiers |
| `on_site_contact_name` | String(128) | NO | — | Contact name snapshot |
| `on_site_contact_phone` | String(64) | YES | NULL | Optional single contact method |
| `on_site_contact_email` | String(254) | YES | NULL | Optional single contact method |
| `route_state` | String(16) | NO | — | `READY`, `PENDING`, `STALE`, or `UNAVAILABLE` |
| `route_retrieved_at_utc`, `route_source_revision` | DateTime/String | YES | NULL | Initial route provenance |
| `closure_reason` | String(2000) | YES | NULL | Required by application when unresolved spans remain |
| `closure_brief` | String(20000) | YES | NULL | Deterministic factual close-out text |
| `closure_brief_generated_at_utc` | DateTime | YES | NULL | Brief generation time |
| `ai_brief` | Text | YES | NULL | Latest AI incident brief (Markdown), separate from the factual closure brief; generated asynchronously after closure and readable from history; failed generation keeps the previous one |
| `ai_brief_generated_at_utc` | DateTime | YES | NULL | Latest successful AI brief generation time; saving a brief leaves `updated_at_utc` unchanged |
| `created_at_utc`, `created_by`, `updated_at_utc` | DateTime/Integer | NO | — | Lifecycle and last-mutation metadata |
| `closed_at_utc`, `closed_by` | DateTime/Integer | YES | NULL | Set when closed; `closed_at_utc` indexed |

### 2.51 `fiber_incident_circuits` — Incident Circuit Snapshots (8 columns)

Copies the selected Network Order/Circuit directory fields so history survives reference-table edits.

| Column | Type | Nullable | Default | Notes |
|---|---|---|---|---|
| `id` | Integer | NO | Auto | Primary key |
| `incident_id` | Integer | NO | — | FK to `fiber_incidents.id`, cascade delete; indexed with `display_order` |
| `source_directory_id` | Integer | YES | NULL | Original directory row ID; not a foreign key |
| `circuit_network_order_id`, `company` | String(200) | NO | — | Snapshot labels |
| `a_location`, `z_location` | String(250) | NO | — | Snapshot endpoint labels |
| `display_order` | Integer | NO | — | Stable display ordering |

### 2.52 `fiber_incident_sections` — Incident-Owned Source Spans (14 columns)

One unique source span snapshot/restoration state per incident; unique `(incident_id, gis_span_id)`. The column name is retained for compatibility with the earlier GIS source model.

| Column | Type | Nullable | Default | Notes |
|---|---|---|---|---|
| `id` | Integer | NO | Auto | Primary key |
| `incident_id` | Integer | NO | — | FK to incident, cascade delete |
| `gis_span_id` | String | NO | — | Stable source span identifier; unique with incident |
| `name` | String(255) | NO | — | Source display name |
| `from_node_id`, `to_node_id` | String(128) | NO | — | Stable route endpoints |
| `geometry_geojson` | Text | NO | — | Validated 2D WGS 84 LineString/MultiLineString snapshot |
| `measured_length_m` | Float | YES | NULL | Source meters; zero/null means unknown |
| `restoration_state` | String(16) | NO | — | `DAMAGED` or `RESTORED` |
| `restored_at_utc`, `restored_by` | DateTime/Integer | YES | NULL | Set on restoration |
| `source_revision` | String | YES | NULL | Source provenance |
| `span_number`, `section` | String(128) | YES | NULL | Source cable span number and section (mapped `span`/`section` columns) captured when traced; NULL for sections traced before `FiberIncidentSectionSpanLabels` or when the source value is blank |

### 2.53 `fiber_incident_routes` — Route Snapshots (11 columns)

Initial and additional confirmed source routes, each retaining its endpoints and provenance.

| Column | Type | Nullable | Default | Notes |
|---|---|---|---|---|
| `id` | Integer | NO | Auto | Primary key |
| `incident_id` | Integer | NO | — | FK to incident, cascade delete; indexed with `kind` |
| `kind` | String(16) | NO | — | `INITIAL` or `ADDITIONAL` |
| `start_splice_id`, `end_splice_id` | String(128) | NO | — | Route query endpoints |
| `route_state` | String(16) | NO | — | `READY`, `PENDING`, `STALE`, or `UNAVAILABLE` |
| `retrieved_at_utc` | DateTime | YES | NULL | Source retrieval time |
| `source_revision`, `source_link_id` | String | YES | NULL | Source revision and configured source-table ID |
| `source_link_name_snapshot` | String(255) | YES | NULL | Source-table label at query time |
| `total_measured_length_m` | Float | YES | NULL | Sum of source measurements only |

### 2.54 `fiber_incident_route_spans` — Ordered Route Membership (3 columns)

Join table from a route snapshot to incident-owned span rows.

| Column | Type | Nullable | Default | Notes |
|---|---|---|---|---|
| `route_snapshot_id` | Integer | NO | — | PK part; FK to route, cascade delete |
| `incident_section_id` | Integer | NO | — | PK part; FK to section, cascade delete |
| `sequence` | Integer | NO | — | Positive span order; unique with `route_snapshot_id` |

### 2.55 `fiber_incident_route_points` — Splice/Handhole Snapshots (10 columns)

Stores source points separately from their route-line geometries.

| Column | Type | Nullable | Default | Notes |
|---|---|---|---|---|
| `id` | Integer | NO | Auto | Primary key |
| `route_snapshot_id`, `incident_id` | Integer | NO | — | FKs to route/incident; cascade delete |
| `gis_feature_id` | String(128) | NO | — | Stable source point ID; legacy column name retained |
| `kind` | String(16) | NO | — | `SPLICE_POINT` or `HANDHOLE` |
| `name` | String(255) | NO | — | Source label |
| `on_span_id` | String(128) | YES | NULL | Related source span |
| `sequence` | Integer | YES | NULL | Route order when supplied; indexed with route ID |
| `geometry_geojson` | Text | NO | — | Validated WGS 84 Point snapshot |
| `source_revision` | String | YES | NULL | Source provenance |

### 2.56 `fiber_incident_crew_identities` — Retired Individual Crew Roster (10 columns)

Legacy table created by the original Fiber Incident Console migration. The current application no longer reads or writes individual crew identities; it remains in the EF migration-owned schema and is not converted into counted groups.

| Column | Type | Nullable | Default | Notes |
|---|---|---|---|---|
| `id` | Integer | NO | Auto | Primary key |
| `crew_type` | String(16) | NO | — | `AECC` or `CONTRACTOR`; indexed |
| `company_name` | String(128) | YES | NULL | Contractor company; AECC is stored as `AECC` |
| `crew_name` | String(128) | NO | — | Crew label |
| `lead_name` | String(128) | YES | NULL | Lead snapshot |
| `email` | String(254) | YES | NULL | Optional single address |
| `phone` | String(64) | YES | NULL | Optional contact number |
| `created_at_utc`, `created_by`, `updated_at_utc` | DateTime/Integer | NO/YES | — | Identity audit fields |

### 2.57 `fiber_incident_crews` — Retired Individual Crew Assignments (15 columns)

Legacy assignment table. It remains in the schema for migration compatibility but is not used by current incident-detail, board, or staffing reads/writes.

| Column | Type | Nullable | Default | Notes |
|---|---|---|---|---|
| `id` | Integer | NO | Auto | Primary key |
| `incident_id` | Integer | NO | — | FK to incident, cascade delete; indexed |
| `crew_identity_id` | Integer | NO | — | FK to stable identity, delete restricted; indexed |
| `crew_type`, `company_name`, `crew_name`, `lead_name`, `email`, `phone` | String | Mixed | — | Assignment-time snapshot |
| `dispatched_at_utc`, `on_site_at_utc`, `work_started_at_utc`, `work_completed_at_utc` | DateTime | YES | NULL | Optional ordered milestones |
| `created_at_utc`, `created_by` | DateTime/Integer | NO/YES | — | Assignment audit fields |

### 2.58 `fiber_incident_timeline` — Incident Response Timeline (14 columns)

Append-only creation, crew-group milestone, restoration, note, communication, closure, and artifact events.

| Column | Type | Nullable | Default | Notes |
|---|---|---|---|---|
| `id` | Integer | NO | Auto | Primary key |
| `incident_id` | Integer | NO | — | FK to incident, cascade delete; indexed with `event_at_utc` |
| `event_type` | String(32) | NO | — | `INCIDENT_CREATED`, `CREW_MILESTONE`, `SECTION_ADDED`, `SECTION_RESTORED`, `OPERATOR_NOTE`, `COMMUNICATION_OUTCOME`, `INCIDENT_CLOSED`, `ARTIFACT_OUTCOME` |
| `body` | Text | YES | NULL | Operator text or non-sensitive event description |
| `event_at_utc`, `recorded_at_utc` | DateTime | NO | — | Event and recording times |
| `actor_user_id` | Integer | YES | NULL | Actor user ID |
| `actor_display_name` | String(128) | YES | NULL | Actor snapshot |
| `crew_assignment_id` | Integer | YES | NULL | Legacy individual-assignment reference retained for history; current group events leave it NULL, and the ID is not resolved against the retired assignment table |
| `section_id`, `communication_id`, `route_snapshot_id` | Integer | YES | NULL | Optional current child references |
| `range_start_splice_id`, `range_end_splice_id` | String(128) | YES | NULL | Range-restoration endpoints |

### 2.59 `fiber_incident_communications` — Reviewed Update Drafts (9 columns)

One editable incident update batch; sent message history remains in `operational_emails`.

| Column | Type | Nullable | Default | Notes |
|---|---|---|---|---|
| `id` | Integer | NO | Auto | Primary key |
| `incident_id` | Integer | NO | — | FK to incident, cascade delete; indexed with creation time |
| `created_by` | Integer | NO | — | Draft owner |
| `created_at_utc`, `updated_at_utc` | DateTime | NO | — | Draft timestamps |
| `subject` | String(250) | NO | — | Editable subject |
| `body` | Text | NO | — | Shared editable text, bounded to 200,000 characters |
| `recipient_snapshot_json` | Text | NO | — | Reviewed company groups and exact To recipients |
| `state` | String(16) | NO | — | `DRAFT`, `SENDING`, `SENT`, `PARTIAL`, or `FAILED` |

### 2.60 `fiber_incident_communication_deliveries` — Company Delivery Attempts (9 columns)

Each group records one attempt and links to the existing Operational Email history.

| Column | Type | Nullable | Default | Notes |
|---|---|---|---|---|
| `id` | Integer | NO | Auto | Primary key |
| `communication_id` | Integer | NO | — | FK to draft, cascade delete; indexed |
| `company` | String(200) | YES | NULL | Recipient company, null for a manual group |
| `recipient_snapshot_json` | Text | NO | — | Exact recipient group used on this attempt |
| `operational_email_id`, `delivery_id` | Integer | YES | NULL | Linked Operational Email message/delivery IDs |
| `status` | String(16) | NO | — | `PENDING`, `SENT`, or `FAILED` |
| `sent_at_utc` | DateTime | YES | NULL | Successful send time |
| `failure_detail` | String(1000) | YES | NULL | Sanitized failure detail; never stores message body |

### 2.61 `fiber_incident_artifacts` — Closure KMZ Archive (11 columns)

One replaceable KMZ state per incident/type; unavailable/failed rows have no partial content.

| Column | Type | Nullable | Default | Notes |
|---|---|---|---|---|
| `id` | Integer | NO | Auto | Primary key |
| `incident_id` | Integer | NO | — | FK to incident, cascade delete; unique with `type` |
| `type`, `status` | String(16) | NO | — | Artifact type `KMZ`; state `READY`, `UNAVAILABLE`, or `FAILED` |
| `media_type` | String(128) | NO | — | Download content type |
| `filename` | String(255) | NO | — | Download filename |
| `content_bytes` | BLOB | YES | NULL | Complete KMZ only; maximum 20 MiB |
| `byte_count` | Integer | YES | NULL | Stored archive size |
| `sha256` | String(64) | YES | NULL | SHA-256 integrity digest |
| `generated_at_utc` | DateTime | YES | NULL | Last successful/failed generation time |
| `source_revision` | String | YES | NULL | Source revision used for the archive |

### 2.62 `fiber_incident_companies` — Staffing Companies (6 columns)

Reusable company configuration, separate from incident staffing.

| Column | Type | Nullable | Default | Notes |
|---|---|---|---|---|
| `id` | Integer | NO | Auto | Primary key |
| `name` | String(128) | NO | — | Trimmed display name; unique case-insensitively |
| `created_at_utc`, `created_by`, `updated_at_utc`, `updated_by` | DateTime/Integer | Mixed | — | Configuration audit fields |

Companies cannot be deleted while crew types reference them. Renaming a company does not update incident snapshots.

### 2.63 `fiber_incident_crew_types` — Company Crew Types (7 columns)

Reusable crew-type options owned by a company.

| Column | Type | Nullable | Default | Notes |
|---|---|---|---|---|
| `id` | Integer | NO | Auto | Primary key |
| `company_id` | Integer | NO | — | FK to `fiber_incident_companies.id`, delete restricted |
| `name` | String(128) | NO | — | Trimmed display name; unique case-insensitively within company |
| `created_at_utc`, `created_by`, `updated_at_utc`, `updated_by` | DateTime/Integer | Mixed | — | Configuration audit fields |

Crew types cannot be deleted while incident groups reference them. They contain only reusable company/type configuration; lead contact details belong to an incident-specific group.

### 2.64 `fiber_incident_crew_groups` — Counted Incident Staffing (19 columns)

Incident-owned counted group with company/type label snapshots, an incident-specific lead contact, roster names, and server-recorded milestones.

| Column | Type | Nullable | Default | Notes |
|---|---|---|---|---|
| `id` | Integer | NO | Auto | Primary key |
| `incident_id` | Integer | NO | — | FK to `fiber_incidents.id`, cascade delete |
| `crew_type_id` | Integer | NO | — | FK to `fiber_incident_crew_types.id`, delete restricted |
| `company_name_snapshot`, `crew_type_name_snapshot` | String(128) | NO | — | Labels copied at group creation |
| `crew_count` | Integer | NO | — | Count from 1 to 500 |
| `lead_names_json` | Text | NO | — | One to 20 unique lead names, each at most 128 characters |
| `lead_name` | String(128) | YES | NULL | Optional primary lead contact name; separate from the lead-name roster |
| `phone` | String(64) | YES | NULL | Optional validated phone; each group must have a valid phone or email |
| `email` | String(254) | YES | NULL | Optional validated single email address; each group must have a valid phone or email |
| `dispatched_at_utc`, `on_site_at_utc`, `work_started_at_utc`, `work_completed_at_utc`, `released_at_utc` | DateTime | YES | NULL | Optional group-level milestones; server assigned and nondecreasing |
| `created_at_utc`, `created_by`, `updated_at_utc`, `updated_by` | DateTime/Integer | Mixed | — | Group audit fields |

An incident has at most one group per crew type. The primary lead name may be blank; contact validation requires a phone number or single email. The `lead_names_json` roster is retained independently. Released is terminal, does not require work completion, and stops the group count from being included in deployed or incomplete metrics.

### 2.65 `llm_completion_cache` — Short-Lived Complete LLM Responses

Stores only successful, non-empty, complete model responses for identical provider/request fingerprints. The cache is disposable: reads ignore expired rows, writes prune expired rows, and the newest 512 entries are retained. The fingerprint binds request messages and generation settings without storing prompt text or raw API keys. Completion content itself is stored as ordinary SQLite text; protect the database file and backups accordingly.

| Column | Type | Nullable | Default | Index / constraint |
|---|---|---|---|---|
| `fingerprint` | String(64) | NO | — | Primary key; lowercase SHA-256 request fingerprint |
| `provider` | String(64) | NO | — | Provider identifier |
| `model` | String(256) | NO | — | Model name |
| `completion_text` | Text | NO | — | Successful complete response (up to 1,000,000 characters) |
| `finish_reason` | String | YES | NULL | Provider finish reason |
| `created_at_utc` | DateTime text | NO | — | Creation instant using the shared SQLite timestamp format |
| `expires_at_utc` | DateTime text | NO | — | Six-hour expiry; indexed |

---

## 3. Schema Evolution Strategy

EF Core migrations are the only schema history. `__EFMigrationsHistory` records applied migrations; the one-shot `migrate` service ([`NocIfc.Migrator`](src/NocIfc.Migrator/Program.md)) applies them before the API, Worker, and Webhook start. Those hosts never migrate. Their readiness requires the latest migration compiled into the build, and fails closed otherwise.

The first migration, `Baseline_Alembic_20261125_0025`, recreates the canonical schema the retired Alembic tooling produced. Existing Alembic databases at `20261125_0025` are adopted against the embedded snapshot. The migrator also recognizes and transactionally repairs one documented legacy shape; unknown differences are refused. See [Migration Compatibility](MIGRATION_COMPATIBILITY.md) for the exact acceptance boundary and rollback guidance.

### Adding a schema or data migration

1. Change the entity and mapping in `NocIfcDbContext` (and `contracts/column_defaults.json` for app-side defaults), then run `dotnet ef migrations add <Name> --project src/NocIfc.Infrastructure --startup-project src/NocIfc.Infrastructure --output-dir Persistence/EntityFramework/Migrations`.
2. Review the generated SQL. SQLite rebuilds tables for most column changes; check large tables, foreign keys, and indexes. Put deterministic data conversions in the migration (`migrationBuilder.Sql`).
3. Update the raw-SQL stores that touch the changed tables in the same change.
4. Never edit or regenerate a released migration, especially the baseline, and never add runtime schema creation to a host.
5. Test a fresh database, an adopted Alembic-shaped database, and a second run with nothing pending (see `EntityFrameworkMigrationTests`).

Default data seeds are separate and conditional: `DatabaseSeeder` runs after migrations in the same `migrate` service.

### Data Migrations

When a column's semantics change, put the conversion in the migration. For example, the historical priority conversion (`monitored_locations.priority` from Integer to labels) would be written as:

```csharp
migrationBuilder.Sql("""
    UPDATE monitored_locations SET priority = CASE
        WHEN priority = '1' OR priority = 1 THEN 'P1-Critical'
        WHEN priority = '2' OR priority = 2 THEN 'P2-High'
        ELSE 'P3-Moderate' END
    WHERE priority IS NOT NULL AND CAST(priority AS INTEGER) = priority
    """);
```

---

## 4. Index Strategy

### Index Summary by Table

Entries may group independent indexes for brevity; a grouped row does not imply a composite index. Primary-key indexes are omitted unless their non-integer type is a design note.

| Table | Column(s) | Index Type | Purpose |
|---|---|---|---|
| `users` | `username` | UNIQUE | Login lookup |
| `role_permissions` | `permission_id` | B-tree | Find holders of a permission (last-administrator check) |
| `user_roles` | `role_id` | B-tree | Users assigned a role |
| `users` | `session_token` | B-tree | Session validation |
| `users` | `email_normalized` | UNIQUE | Case-folded email lookup and uniqueness when present |
| `users` | `account_type`, `is_active` | B-tree | Account directory filtering and active-account checks |
| `users` | `last_login_at`, `last_activity_at` | B-tree | Recent access reporting |
| `user_sessions` | `user_id` | B-tree | Sessions by account |
| `user_sessions` | `token` | UNIQUE | Session lookup |
| `failed_login_attempts` | `attempted_at` | B-tree | Failed-login threshold and expiry queries |
| `registration_invites` | `username`, `token_hash`, `expires_at`, `email_normalized` | B-tree/UNIQUE | Pending invite lookup, token validation, and normalized email lookup |
| `email_change_requests` | `user_id`, `status` | B-tree | Pending recovery-email review lookup |
| `email_change_requests` | `requested_email_normalized`, `requested_at` | B-tree | Email collision and review/retention queries |
| `email_change_requests` | `verification_token_hash` | UNIQUE | One-time email verification lookup |
| `password_reset_requests` | `user_id`, `identifier_hash`, `requester_ip`, `status`, `requested_at` | B-tree | Recovery queue, identifier matching, rate limiting, and retention |
| `password_reset_tokens` | `request_id`, `user_id`, `expires_at` | B-tree | Tokens by request/user and expiration |
| `password_reset_tokens` | `token_hash` | UNIQUE | One-time reset-token lookup |
| `account_audit_events` | `actor_user_id`, `subject_user_id`, `event_type`, `created_at` | B-tree | Account audit filtering and chronology |
| `scheduler_job_config` | `job_key` | UNIQUE | Runtime schedule configuration lookup |
| `operational_email_templates` | `template_key` | UNIQUE/B-tree | Template lookup and uniqueness |
| `operational_email_signatures` | `name` | UNIQUE/B-tree | Signature lookup and unique names |
| `operational_email_signatures` | `is_active`, `is_default` | B-tree | Available/default signature lookup |
| `operational_emails` | `template_key`, `created_by_user_id`, `signature_id`, `parent_email_id`, `schedule_type`, `next_run_at`, `status`, `created_at` | B-tree | Template/history, linked follow-up, and due schedule queries |
| `operational_emails` | `group_id` | B-tree | Company-specific messages created from one composer submission |
| `operational_emails` | `status`, `next_run_at` | Composite B-tree | Worker due-schedule scan |
| `operational_email_attachments` | `operational_email_id` | B-tree | Message attachment lookup |
| `operational_email_deliveries` | `operational_email_id`, `signature_id`, `status`, `attempted_at`, `sent_at` | B-tree | Delivery history, source selection, and status filtering |
| `fiber_incidents` | `status`, `started_at_utc`, `closed_at_utc` | B-tree | Active-board query, age ordering, and archive browsing |
| `fiber_incident_circuits` | `incident_id`, `display_order` | Composite B-tree | Ordered circuit snapshots |
| `fiber_incident_sections` | `incident_id`, `gis_span_id` | UNIQUE composite | One state/snapshot per source span per incident |
| `fiber_incident_routes` | `incident_id`, `kind` | Composite B-tree | Incident route snapshots |
| `fiber_incident_route_spans` | `route_snapshot_id`, `sequence` | UNIQUE composite | Ordered route membership |
| `fiber_incident_route_points` | `route_snapshot_id`, `sequence` | B-tree | Ordered splice/handhole snapshots |
| `fiber_incident_crew_identities` | `crew_type` | B-tree | Retired roster-table index; not queried by the current application |
| `fiber_incident_crews` | `incident_id`, `crew_identity_id` | B-tree | Retired assignment-table index; not queried by the current application |
| `fiber_incident_companies` | `name` | UNIQUE | Case-insensitive company name |
| `fiber_incident_crew_types` | `company_id`, `name` | UNIQUE composite | Case-insensitive type name within company |
| `fiber_incident_crew_groups` | `incident_id`, `crew_type_id` | UNIQUE composite | One group per crew type per incident |
| `fiber_incident_crew_groups` | `crew_type_id` | B-tree | Incident group references |
| `fiber_incident_timeline` | `incident_id`, `event_at_utc` | Composite B-tree | Chronological incident history |
| `fiber_incident_communications` | `incident_id`, `created_at_utc` | Composite B-tree | Draft/history lookup by incident |
| `fiber_incident_communication_deliveries` | `communication_id` | B-tree | Company delivery attempt history |
| `fiber_incident_artifacts` | `incident_id`, `type` | UNIQUE composite | One current KMZ artifact per incident |
| `roles` | `name` | UNIQUE | Role lookup |
| `articles` | `link` | UNIQUE | Dedup on ingest |
| `articles` | `published_date` | B-tree | Time-range queries |
| `articles` | `source` | B-tree | Source filtering |
| `articles` | `score` | B-tree | Top-N scoring |
| `articles` | `category` | B-tree | Category filtering |
| `articles` | `is_pinned` | B-tree | Pinned filter |
| `articles` | `ingested_at`, `enrichment_status` | B-tree | Ingestion/enrichment queue filtering |
| `extracted_iocs` | `article_id` | B-tree | Orphan cleanup join |
| `extracted_iocs` | `indicator_type` | B-tree | Type filtering |
| `extracted_iocs` | `indicator_value` | B-tree | IOC search |
| `extracted_iocs` | `detected_at` | B-tree | Time-range queries |
| `cve_items` | `cve_id` | UNIQUE | CVE lookup |
| `cve_items` | `vendor`, `product` | B-tree | Vendor/product filtering |
| `cve_items` | `date_added` | B-tree | Time-range queries |
| `elastic_events` | `id` (String) | PK | Event lookup |
| `elastic_events` | `timestamp` | B-tree | Time-range queries |
| `elastic_events` | `severity` | B-tree | Severity filtering |
| `solarwinds_alerts` | `event_type` | B-tree | Alert classification |
| `solarwinds_alerts` | `node_name` | B-tree | Node lookup |
| `solarwinds_alerts` | `status` | B-tree | Active/resolved filter |
| `solarwinds_alerts` | `mapped_location` | B-tree | Site correlation |
| `solarwinds_alerts` | `received_at` | B-tree | Time-range queries |
| `solarwinds_alerts` | `resolved_at` | B-tree | Resolution time |
| `solarwinds_alerts` | `is_dispatched` | B-tree | Dispatch state |
| `solarwinds_alerts` | `is_ticketed` | B-tree | Ticket state |
| `solarwinds_alerts` | `is_correlated` | B-tree | Correlation state |
| `solarwinds_alerts` | `device_type` | B-tree | Device filtering |
| `shift_logs` | `analyst` | B-tree | User filtering |
| `shift_logs` | `author_role` | B-tree | Role filtering |
| `shift_logs` | `shift_date` | B-tree | Date navigation |
| `shift_logs` | `is_deleted` | B-tree | Soft-delete filter |
| `monitored_locations` | `name` | UNIQUE | Site lookup |
| `monitored_locations` | `loc_type` | B-tree | Type filtering |
| `monitored_locations` | `district` | B-tree | District filtering |
| `monitored_locations` | `priority` | B-tree | Priority sorting |
| `monitored_location_contacts` | `monitored_location_id` | B-tree | Ordered contact lookup and site association |
| `regional_hazards` | `hazard_id` | UNIQUE | Dedup on ingest |
| `regional_hazards` | `updated_at` | B-tree | Time-range / purge |
| `regional_hazards` | `last_seen_at` | B-tree | Current snapshot membership |
| `regional_hazards` | `status` | B-tree | Active-view filtering |
| `regional_hazards` | `expires_at` | B-tree | CAP lifecycle expiry |
| `regional_hazards` | `(status, expires_at)` | Composite B-tree | Current-alert query |
| `regional_outages` | `outage_type` | B-tree | Type filtering |
| `regional_outages` | `is_resolved` | B-tree | Active filter |
| `cloud_outages` | `provider` | B-tree | Provider filtering |
| `cloud_outages` | `is_resolved` | B-tree | Active filter |
| `cloud_outages` | `updated_at` | B-tree | Time-range / purge |
| `cloud_outages` | `provider`, `external_id` | UNIQUE composite | Stable provider incident identity |
| `bgp_anomalies` | `asn` | B-tree | ASN filtering |
| `bgp_anomalies` | `is_resolved` | B-tree | Active filter |
| `crime_incidents` | `id` (String) | PK | External ID dedup |
| `crime_incidents` | `timestamp` | B-tree | Time-range / purge |
| `crime_incidents` | `is_alert_dispatched` | B-tree | Dispatch state |
| `daily_briefings` | `report_date` | UNIQUE | One-per-day |
| `daily_threat_scores` | `record_date` | UNIQUE | One-per-day |
| `dashboard_metric_history` | `recorded_hour` | UNIQUE | One-per-hour |
| `infrastructure_stability` | `device_id`, `sampled_at` | UNIQUE | One sample per device and hour |
| `infrastructure_stability` | `sampled_at` | INDEX | Window reads and retention |
| `infrastructure_stability_devices` | `metric`, `node`, `interface` | UNIQUE | One row per reported device |
| `infrastructure_stability_devices` | `node` | INDEX | Matching SolarWinds node names |
| `infrastructure_change_requests` | `display_id` | UNIQUE | One row per change request |
| `infrastructure_mops` | `mop_date` | — | List and brief by date |
| `infrastructure_mops` | `source_email_id` | UNIQUE | One MOP per suggested Fiber Maintenance Notification |
| `feed_sources` | `url` | UNIQUE | Dedup on ingest |
| `keywords` | `word` | UNIQUE | Keyword lookup |
| `saved_reports` | `title` | B-tree | Title search |
| `saved_reports` | `created_at` | B-tree | Date sorting |
| `software_assets` | `name` | B-tree | Name search |
| `hardware_assets` | `ip_address` | B-tree | IP lookup |
| `hardware_assets` | `asset_name` | B-tree | Name search |
| `user_weather_prefs` | `username` | B-tree | User lookup |
| `timeline_events` | `timestamp` | B-tree | Time-range |
| `timeline_events` | `source` | B-tree | Source filtering |
| `timeline_events` | `event_type` | B-tree | Type filtering |
| `timeline_events` | `site_name` | B-tree | Site-scope filtering |
| `node_aliases` | `node_pattern` | B-tree | Node-pattern lookup |
| `equipment` | `site_id` | B-tree | Site reference guard / join |
| `equipment` | `tech_id` | B-tree | Tech reference guard / join |
| `personnel` | `site_id` | B-tree | Site reference guard / join |
| `llm_completion_cache` | `expires_at_utc` | B-tree | Expired-entry pruning |

### SQLite WAL and connection settings

The migrator runs `PRAGMA journal_mode=WAL` once after migrating; WAL mode persists in the database file. No other tuning PRAGMAs (`synchronous`, `cache_size`, `mmap_size`, `temp_store`) are set, so SQLite defaults apply. Runtime connections come from `SqliteConnectionFactory` (read/write, `Pooling=false`); lock waits use Microsoft.Data.Sqlite's default 30-second command timeout. Backup snapshots set `busy_timeout=60000` on their own connection, and `database_maintenance` runs `PRAGMA optimize` plus a passive WAL checkpoint. See [C# SQLite connection ownership](#c-sqlite-connection-ownership).

---|---|---|
| `synchronous` | NORMAL | Reduced fsync (WAL ensures crash safety) |
| `cache_size` | -16000 | 16 MB page cache |
| `temp_store` | MEMORY | Temp tables in RAM |
| `mmap_size` | 67108864 | 64 MiB memory-mapped I/O |

---

## 5. Startup Migration and Bootstrap Sequence

On `dev`, the one-shot `migrate` service runs before the C# hosts on every `docker compose up`; the API, Worker, Webhook, and `restore-preparer` start only if it exits 0. During coordinated restore, the API, Worker, and Webhook pause or gate writers until restore recovery lets them resume; the preparer finishes or stops claiming jobs before the live database is replaced.

### Phase 1 — Create, adopt, or migrate

[`DatabaseMigrator`](src/NocIfc.Infrastructure/Persistence/EntityFramework/DatabaseMigrator.md) creates a missing database from the baseline, adopts a canonical or recognized legacy Alembic `20261125_0025` database, or applies pending EF migrations under EF's SQLite migration lock. Unsupported schemas/data are refused before changes. A canonical current database receives no DDL.

### Phase 2 — SQLite settings

The migrator enables WAL (persistent in the database file). A newly created database file gets mode `0600`. The C# adapters open non-pooled `Microsoft.Data.Sqlite` connections through `SqliteConnectionFactory` and `NocIfcDbContext.Create`.

### Phase 3 — Conditional data bootstrap ([`DatabaseSeeder`](src/NocIfc.Infrastructure/Persistence/EntityFramework/DatabaseSeeder.md))

Creates missing starter roles (`admin`, `analyst`, `viewer`, and `user-admin`) with permission IDs from the catalog and keeps `system.admin` on `admin`; operator edits to other roles are never overwritten. A one-time catalog step (`permission_catalog_version`) resets the analyst baseline and maps the legacy AI grant conservatively. Creates the `admin` user, assigned to the `admin` role, if `DEFAULT_ADMIN_PASSWORD` is set and no users exist.

**Initial admin credentials:** username `admin` and the value of `DEFAULT_ADMIN_PASSWORD`; no user is created when that variable is empty. Optional `DEFAULT_ADMIN_EMAIL` is normalized and verified for recovery/reviewer notifications. If supplied later for an existing email-less bootstrap admin, the next `migrate` run applies it as trusted configuration and completes any matching pending initial recovery-email request.

### Default RSS feeds

Seeds 7 default feeds if they don't exist:

| Feed | URL |
|---|---|
| The Hacker News | `https://feeds.feedburner.com/TheHackersNews` |
| Krebs on Security | `https://krebsonsecurity.com/feed/` |
| BleepingComputer | `https://www.bleepingcomputer.com/feed/` |
| WSJ World News | `https://feeds.a.dj.com/rss/RSSWorldNews.xml` |
| CISA Advisories | `https://www.cisa.gov/cybersecurity-advisories/all.xml` |
| Dark Reading | `https://www.darkreading.com/rss.xml` |
| The Record | `https://therecord.media/feed/` |

### Default keywords

Seeds 70 security-weighted keywords (weight range 30–90). Key examples:

| Keyword | Weight | Keyword | Weight |
|---|---|---|---|
| `ransomware` | 90 | `lockbit` | 85 |
| `breach` | 85 | `blackcat` | 85 |
| `zero-day` | 85 | `log4shell` | 85 |
| `rce` | 80 | `cobalt strike` | 80 |
| `apt` | 80 | `log4j` | 80 |

### System configuration and demo assets

Creates a single default `SystemConfig` row if none exists.

### Article score updates

New RSS article scores are contextual assessments (method version 2), with keyword weights as one relevance signal and separate factor/explanation, confidence, feed reliability, freshness, and status values. The `AddArticleScoringAndSourceSync` migration preserves each existing effective `score` in `legacy_score` and leaves its status `legacy`; startup/bootstrap never rescales the corpus. Historical rescoring is a separate, bounded Migrator maintenance command.

---

## 6. Key Design Decisions

### Declared Foreign Key Constraints

The schema declares foreign keys for independently revocable sessions, account-recovery requests/tokens, account-audit actor/subject references, monitored-site contacts, Operational Email records, and Fiber Incident child snapshots:

- `user_sessions.user_id` → `users.id`.
- `monitored_location_contacts.monitored_location_id` → `monitored_locations.id` (`ON DELETE CASCADE`; the stores also delete contacts explicitly).
- `email_change_requests.user_id` and `reviewed_by_id` → `users.id`.
- `password_reset_requests.user_id` and `reviewed_by_id` → `users.id`.
- `password_reset_tokens.request_id` → `password_reset_requests.id`; `user_id` → `users.id`.
- `account_audit_events.actor_user_id` and `subject_user_id` → `users.id`.
- `operational_email_templates.updated_by_user_id` and `operational_emails.created_by_user_id` → `users.id`.
- `operational_email_signatures.created_by_user_id` and `updated_by_user_id` → `users.id`.
- `operational_emails.signature_id` and `operational_email_deliveries.signature_id` → `operational_email_signatures.id`.
- `operational_emails.parent_email_id` → `operational_emails.id` for maintenance close-outs and fiber outage follow-ups/resolution notices.
- `operational_email_attachments.operational_email_id` and `operational_email_deliveries.operational_email_id` → `operational_emails.id` (`ON DELETE CASCADE` declaration).
- `equipment.site_id` and `personnel.site_id` → `monitored_locations.id`; `equipment.tech_id` → `personnel.id` (all `ON DELETE RESTRICT`).
- `role_permissions.role_id` and `role_site_types.role_id` → `roles.id` (`ON DELETE CASCADE`); `user_roles.user_id` → `users.id` (`ON DELETE CASCADE`) and `user_roles.role_id` → `roles.id` (`ON DELETE RESTRICT`).
- Fiber Incident circuit snapshots, sections, routes, route points, legacy crew assignments, counted crew groups, timeline rows, communications, and artifacts reference `fiber_incidents.id` with `ON DELETE CASCADE`.
- `fiber_incident_route_spans.route_snapshot_id` → `fiber_incident_routes.id` and `incident_section_id` → `fiber_incident_sections.id` (both cascade); legacy `fiber_incident_crews.crew_identity_id` → `fiber_incident_crew_identities.id` (`RESTRICT`); `fiber_incident_crew_types.company_id` → `fiber_incident_companies.id` (`RESTRICT`); `fiber_incident_crew_groups.crew_type_id` → `fiber_incident_crew_types.id` (`RESTRICT`); `fiber_incident_communication_deliveries.communication_id` → `fiber_incident_communications.id` (cascade).

The bundled native SQLite library (`e_sqlite3`) enables `PRAGMA foreign_keys` by default and the connection setup does not turn it off, so these declarations are enforced on the raw-SQL connections (`SqliteResourceStoreTests.ForeignKeysAreEnforcedOnRawConnections` pins this). Stores still handle references themselves (returning Resource Management rows to the home base, or a clear 422 for an unknown site/tech) instead of surfacing a constraint error; backup restore switches enforcement off only around its bulk copy. Other relationships—including `user_weather_prefs.username`, `extracted_iocs.article_id`, and alert/site-name mappings—are logical joins without declared foreign keys. Hourly maintenance removes orphaned IOC rows.

### JSON Columns for Flexible Data

Used in these tables:

| Table | Column | Contents |
|---|---|---|
| `role_permissions`, `role_site_types` | `permission_id`, `site_type` | Role grants (one row each, replacing the former JSON arrays) |
| `articles` | `keywords_found` | Matched keyword list |
| `solarwinds_alerts` | `raw_payload` | Full webhook JSON |
| `geojson_cache` | `data` | GeoJSON FeatureCollection |
| `account_audit_events` | `event_detail` | Structured account/security audit details |
| `operational_emails` | `fields_json`, `to_recipients`, `cc_recipients`, `bcc_recipients` | Form inputs and address snapshots |
| `operational_email_deliveries` | Recipient lists, `fields_json`, `attachment_names` | Immutable SMTP attempt snapshots |
| `fiber_incident_communications` | `recipient_snapshot_json` | Reviewed recipient groups and company associations |
| `fiber_incident_communication_deliveries` | `recipient_snapshot_json` | Exact recipient group used for each delivery attempt |
| `fiber_incident_crew_groups` | `lead_names_json` | Incident-specific lead-name list |

SQLite stores JSON as TEXT. Queries use string matching, not native JSON operators.

### C# SQLite connection ownership

The active runtime uses `SqliteConnectionFactory` with pooling disabled; each adapter operation opens and disposes its own connection and explicitly scopes transactions around multi-row mutations. API and Worker share the same SQLite file, so writes remain bounded and restore coordination drains application writers before replacing the database. SQLite is the only supported application database.

### String Primary Keys

Two tables use String PKs instead of autoincrement Integer:

| Table | PK | Source |
|---|---|---|
| `elastic_events` | `id` (String) | Elasticsearch document `_id` |
| `crime_incidents` | `id` (String) | External API incident ID |
| `geojson_cache` | `feed_name` (String) | Feed identifier (singleton per feed) |

### Singleton Pattern — `system_config`

Bootstrap creates one default `SystemConfig` row when the table is empty, and the application normally reads/writes the first row. The schema does not enforce a singleton constraint, so database tooling should not add duplicate rows.

### Soft Delete — `shift_logs`

Shift log entries use `is_deleted = True` rather than physical deletion. The API filters `is_deleted == False` by default. The `content` is preserved for audit but hidden from summaries.

### Timestamp Conventions

Most application timestamps are written as naive UTC `datetime` values and the frontend interprets timezone-less server timestamps as UTC before displaying them in `America/Chicago` via `web/src/utils/timezone.ts`. Some fields are intentionally different: scheduler daily/weekly settings store `America/Chicago`; `SolarWindsAlert.sw_timestamp` preserves the source as a raw **String**; and the risk-alert cooldown helper writes a Central-time-aware value into a SQLite `DateTime` column (SQLite does not preserve the timezone offset). Do not assume every legacy timestamp column has an enforced UTC timezone.

---

## 7. Data Retention Policies

Centralized retention is enforced by the hourly **`database_maintenance` C# Worker job**, which calls `DangerZoneCommands.RunDatabaseMaintenanceAsync()` and `SqliteDangerZoneStore.RunDatabaseMaintenanceAsync()`. Crime synchronization also prunes its own seven-day window while inserting a new snapshot.

### Centralized Maintenance (`database_maintenance` — runs every 60 min)

| Table | Retention Rule | SQL Logic |
|---|---|---|
| `articles` | **Scored LOW or uncertain below 50, unpinned and older than 3 days:** delete | `WHERE (score_status = 'scored' AND score < 50 OR score_status = 'uncertain' AND score < 50) AND published_date < now()-3d AND is_pinned = False` |
| `articles` | **Unpinned > 30 days:** delete | `WHERE published_date < now()-30d AND is_pinned = False` |
| `solarwinds_alerts` | **> 60 days:** delete | `WHERE received_at < now()-60d` |
| `regional_hazards` | **Non-active > 48 hours:** delete | `WHERE status != 'active' AND updated_at < now()-48h`; verified active NWS messages are retained through CAP expiry/update/cancel |
| `regional_outages` | **> 12 hours:** delete | `WHERE detected_at < now()-12h` |
| `bgp_anomalies` | **> 12 hours:** delete | `WHERE detected_at < now()-12h` |
| `dashboard_metric_history` | **> 30 days:** delete | `WHERE recorded_hour < now()-30d` |
| `cve_items` | **> 7 days:** delete | `WHERE date_added < now()-7d` |
| `cloud_outages` | **Resolved > 24 hours:** delete | `WHERE is_resolved=True AND updated_at < now()-24h` |
| `cloud_outages` | **Unresolved > 14 days:** delete | `WHERE is_resolved=False AND updated_at < now()-14d` |
| `crime_incidents` | **> 7 days:** delete | `WHERE timestamp < now()-7d` |
| `extracted_iocs` | **Orphaned (no parent article):** delete | `WHERE article_id NOT IN (SELECT id FROM articles)` |
| `internal_risk_snapshots` | **> 90 days:** delete | `WHERE timestamp < now()-90d` |
| `timeline_events` | **> 90 days:** delete | `WHERE timestamp < now()-90d` |
| `elastic_events` | **> 72 hours:** delete | `WHERE timestamp < now()-72h` |
| `failed_login_attempts` | **> 24 hours:** delete | `WHERE attempted_at < now()-24h` |
| `password_reset_tokens` | Expired/used tokens older than 30 days | `expires_at < now() OR used_at IS NOT NULL`, and `created_at < now()-30d` |
| `password_reset_requests` | Pending > 30 days becomes expired; terminal/unmatched rows > 90 days are deleted | Status and `requested_at` filters |
| `email_change_requests` | Expired verification requests become expired; terminal rows > 90 days are deleted | Verification expiry and status/`requested_at` filters |

### Other C# write-path cleanup

`CrimeDataSyncClient` supplies a seven-day cutoff to `SqliteCrimeDataSyncStore.SaveNewIncidentsAsync`, so a successful crime refresh inserts/deduplicates the current source rows and prunes older incidents in the same transaction. Other table retention is centralized in the hourly Worker maintenance job above.

### Tables With No Automatic Purge

| Table | Reason |
|---|---|
| `users` | Persistent account data |
| `roles` | Persistent permission definitions |
| `system_config` | Singleton — never deleted |
| `feed_sources` | Persistent configuration |
| `keywords` | Persistent scoring dictionary |
| `saved_reports` | User-created — manual delete only |
| `shift_logs` | Soft-deleted via `is_deleted` — retained indefinitely |
| `software_assets` | Persistent inventory — replaced on CSV import |
| `hardware_assets` | Persistent inventory — replaced on CSV import |
| `daily_briefings` | Historical — one per day, retained |
| `daily_threat_scores` | Historical time series — no purge |
| `monitored_locations` | Persistent site registry |
| `monitored_location_contacts` | Persistent optional site contacts; removed with their site during explicit site replacement/deletion |
| `node_aliases` | Persistent mapping table |
| `user_weather_prefs` | Persistent user preferences |
| `user_sessions` | Removed by logout/reset/role or administrator revocation; no age-based purge |
| `registration_invites` | Expired, used, and revoked invitation records are retained for history |
| `account_audit_events` | Security audit history is retained |
| `scheduler_job_config` | Persisted schedule rows are retained |
| `operational_email_templates` | Shared defaults are retained until changed by an administrator |
| `operational_email_signatures` | Reusable signatures are retained; deactivation preserves old snapshots |
| `operational_emails` | Sent-message and recurring-schedule records are retained; no automatic purge |
| `operational_email_attachments` | Persisted attachment bytes are retained with their message |
| `operational_email_deliveries` | SMTP attempt and recipient/body history is retained |
| `microsoft_365_status_state` | One latest-poll freshness/error row is retained and updated by each cloud-status poll |
| `fiber_email_contacts` | Fiber contact rows are retained until edited by an administrator |
| `onpage_email_contacts` | ONPAGE department destinations are retained until edited by an administrator |
| `network_order_circuits` | Circuit/network-order references are retained until edited by an administrator |
| `fiber_incidents` and incident child snapshots/timeline | Active and closed response history is retained; closure never purges unresolved spans, crew/contact/circuit snapshots, or timeline entries |
| `fiber_incident_communications` | Drafts and company-scoped delivery snapshots are retained; retries append new delivery attempts |
| `fiber_incident_artifacts` | The current per-incident KMZ state is retained and updated on authorized retry; bytes are included in full SQLite backups |
| `geojson_cache` | Overwritten on each fetch, not purged |
