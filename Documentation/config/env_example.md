# `.env.example` Environment Reference

**Path:** `.env.example`

This is the single reference for every variable in the environment template for the C# API, Worker, Webhook, and migrator; other guides link here instead of repeating it. Copy the template to `.env` (`cp .env.example .env`); Compose injects the values into the backend containers. Configuration keys are case-insensitive, so the code may read `nws_api_user_agent` for `NWS_API_USER_AGENT`. Frontend-only `VITE_API_URL` values are defined in the included Compose file `compose.dev-c.yaml`. The Compose settings below are read by Docker Compose itself, not by the application.

| Variable | Required | Default in template | Read by | Purpose |
|---|---|---|---|---|
| `DATABASE_URL` | No | SQLite container path `/app/data/noc_fusion.db` | C# hosts | Shared SQLite file; Compose maps `/app/data` to `NOC_DATA_DIR` |
| `DEMO_SEED_DATA` | No | `false` | C# `DatabaseSeeder` | Enable synthetic assets, resources, and dashboard trend history only for disposable databases |
| `DEFAULT_ADMIN_PASSWORD` | First boot | change-me placeholder | C# `DatabaseSeeder` | Initial admin password when preparing a fresh database |
| `DEFAULT_ADMIN_EMAIL` | Optional | empty | C# `DatabaseSeeder` | Trusted verified mailbox for the initial administrator |
| `RISK_ALERT_RECIPIENTS` | For alerts | empty | C# runtime settings | Fallback for risk and daily brief recipients; database override takes precedence |
| `REMEDYFORCE_TICKET_EMAIL` | For RCA | empty | C# runtime settings | Fallback ticket destination for escalation |
| `NOC_NOTIFY_EMAIL` | For after-hours | empty | C# runtime settings | Fallback NOC notification destination |
| `NOC_ONPAGE_EMAIL` | For after-hours | empty | C# runtime settings | Fallback NOC on-page destination |
| `ITNETWORK_ONPAGE_EMAIL` | For after-hours | empty | C# runtime settings | Fallback IT/network on-page destination |
| `ELASTIC_URL`, `ELASTIC_API_KEY` | Optional | empty | C# runtime settings | Elastic endpoint and credential; blank URL disables sync |
| `SMTP_TLS_VALIDATION` | No | `strict` | API and Worker `SqliteEmailSender` | SMTP relay certificate check: `strict` (trusted chain, host name, and online revocation), `no-revocation` (skip revocation checks the server cannot reach), or `none` (accept any certificate, as the retired Python mailer did). Other values stop the host at startup. |
| `ELASTIC_VERIFY_CERTS` | No | `true` | C# runtime settings | Fallback TLS certificate verification setting |
| `ELASTIC_CA_CERTS` | No | empty | C# runtime settings | Fallback CA bundle path |
| `ELASTIC_REQUEST_TIMEOUT` | No | `15` | C# runtime settings | Fallback Elasticsearch request timeout in seconds |
| `ELASTIC_MAX_RESULTS` | No | `500` | C# runtime settings | Fallback maximum results per Elastic query page |
| `CRIME_ALERT_SMS`, `CRIME_ALERT_EMAIL` | For crime alerts | empty | C# runtime settings | Fallback crime alert destinations |
| `SAP_STATUS_FEED_URL` | For SAP status | empty | C# runtime settings | SAP tenant RSS/Atom status feed polled by Cloud services; blank shows SAP as not configured |
| `WEBHOOK_HMAC_SECRET` | Optional | empty | C# Webhook | Shared SolarWinds signing secret |
| `WEBHOOK_SIGNATURE_HEADER` | No | `X-SolarWinds-Signature` | C# Webhook | Signature header name |
| `WEBHOOK_TIMESTAMP_HEADER` | No | `X-SolarWinds-Timestamp` | C# Webhook | Replay timestamp header name |
| `WEBHOOK_REPLAY_WINDOW_SECONDS` | No | `300` | C# Webhook | Accepted timestamp age |
| `WEBHOOK_MAX_BODY_BYTES` | No | `1048576` | C# Webhook | Maximum request body size |
| `FIBER_GATEWAY_TOKEN` | For Fiber Incident Console | — | API, fiber gateway | Shared secret the API presents to the fiber gateway; generate with `openssl rand -hex 32`. Without it every fiber SQL request reports the gateway unavailable |
| `WEBSOCKET_MAX_MESSAGE_BYTES` | No | `65536` | C# API | Maximum client WebSocket message |
| `ALLOW_PRIVATE_LLM_ENDPOINTS` | No | `false` | C# LLM settings | Permit private targets for generic OpenAI-compatible connection tests; selected Ollama/vLLM providers can use validated local targets |
| `NOC_MAIN_CORS_ORIGINS` | No | `http://localhost:8501,http://localhost:5173` | Compose → C# API `CORS_ORIGINS` | Main-checkout browser origin allowlist |
| `ALLOW_UNSIGNED_WEBHOOKS` | No | `false` | C# Webhook | Controlled unsigned-webhook migration exception |
| `NOC_MAIN_PUBLIC_APP_URL` | No | `http://localhost:8501` | Compose → C# API `PUBLIC_APP_URL` | Main-checkout registration link base URL |
| `NWS_API_USER_AGENT` | No | `NOC-IFC/2.0 (https://test.weasts.net)` | C# API (forecast) and Worker (alerts) | Identifies NWS requests; set the deployed public URL. `DEFAULT_ADMIN_EMAIL`, when set, is appended as the contact |
| `REGISTRATION_INVITE_TTL_HOURS` | No | `72` | C# API | Default invite lifetime |
| `BACKUP_ENCRYPTION_ACTIVE_KEY_ID` | For backups | `primary` | C# backup service | Active key ID for new encrypted full backups |
| `BACKUP_ENCRYPTION_KEYS` | For backups | empty | C# backup service | JSON map of 32-byte hex backup keys; never commit or include in backup packages |
| `BACKUP_MAX_BYTES` | No | `10737418240` | C# backup service | Maximum encrypted backup/upload size; default 10 GiB, maximum 100 GiB |

## Compose settings

These choose the main production stack. Compose defaults to project `noc_ifc`, data directory `./data`, and host ports 8101/8100/8501/5173. The `NOC_MAIN_*` names are intentional: a `.env` left over from `dev` uses generic `NOC_DATA_DIR`/`NOC_*_PORT` values and cannot redirect the main database or ports. Because Compose lets `COMPOSE_PROJECT_NAME` in `.env` override YAML `name:`, use `./compose-main.sh` for Compose commands on `main`; it pins the project to `noc_ifc`. Compose still loads `.env` for application secrets and settings; use the main checkout's production values for those.

| Variable | Main default | Purpose |
|---|---|---|
| `COMPOSE_PROJECT_NAME` | `noc_ifc` | Project name for direct Compose use; `./compose-main.sh` enforces `noc_ifc` even if `.env` has a stale value |
| `NOC_MAIN_DATA_DIR` | `./data` | Host directory bound to `/app/data` (SQLite database, backups); it must already exist |
| `NOC_MAIN_API_PORT` | `8101` | Host port for the API; Nginx and Vite proxy to it through the `noc-ifc-api` host-gateway alias |
| `NOC_MAIN_WEBHOOK_PORT` | `8100` | Host port for the SolarWinds webhook |
| `NOC_MAIN_WEB_PORT` | `8501` | Host port for the production web container |
| `NOC_MAIN_VITE_PORT` | `5173` | Host port for the optional `web-dev` Vite server (`dev` profile) |
| `NOC_MAIN_CORS_ORIGINS` | `http://localhost:8501,http://localhost:5173` | Comma-separated browser origin allowlist |
| `NOC_MAIN_PUBLIC_APP_URL` | `http://localhost:8501` | Base URL used for registration links |

Variables marked *runtime settings* are fallbacks: a value saved in **Settings > Application Settings > Notification destinations and Elastic integration** takes precedence, an explicit blank disables that destination, and **Reset to environment** returns to the `.env` value. The API and Worker read the saved values on each use, so no restart is needed. Other variables are read at startup; recreate the container after changing them (for example `CORS_ORIGINS`, which must list the browser's exact origin with scheme and port).

Create a backup key with `openssl rand -hex 32` and set `BACKUP_ENCRYPTION_KEYS` to a JSON object such as `{"primary":"<64-hex-character-key>"}`.

## Security

Never commit `.env`. Replace all development defaults before production deployment. SMTP, LLM provider, and Elastic API credentials may be stored as ordinary fields in `SystemConfig`; the live SQLite database does not apply field-level encryption. The UI never returns stored API keys. Encrypted backup packages protect their database snapshot, while `.env` and environment-only secrets remain external. Keep backup encryption keys separate from the database volume and retain old key IDs until backups using them are retired. Saved operational integration settings are shared dynamically by the C# API and Worker; null database overrides use the environment value.
