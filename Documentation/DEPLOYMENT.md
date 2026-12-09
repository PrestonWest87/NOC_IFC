# NOC Intelligence Fusion Center — Enterprise Deployment Guide

## 1. Prerequisites

| Requirement | Details |
|-------------|---------|
| Docker Engine | v24.0+ with Docker Compose v2 (`docker compose`) |
| Git | v2.30+ for repository cloning |
| RAM | Minimum 2 GB available (4 GB+ recommended for production) |
| Disk | Minimum 10 GB free (20 GB+ recommended for data retention) |
| LLM Endpoint | Optional OpenAI-compatible or local Ollama endpoint; required only for AI-generated features |
| Network | C# dev host ports 8099, 8102, 8503, and optionally 5174 must be available |

Verify prerequisites:

```bash
docker --version          # Docker version 24.0+
docker compose version    # Docker Compose v2
git --version             # git version 2.30+
```

---

## 2. Quick Start

```bash
git clone <repository-url>
cd NOC_IFC

# Create environment file from template
cp .env.example .env      # Edit with your configuration (see Section 4)

# Create the data directory (Compose does not create bind-mount sources)
mkdir -p data-dev
sudo chown -R 10001:10001 data-dev
sudo chmod u+rwx data-dev

# Build and start: `migrate` creates/migrates/seeds the database (requires DEFAULT_ADMIN_PASSWORD
# for a new database), then the C# services start
docker compose up --build -d

# Verify services are running
docker compose ps

# Test API readiness
curl http://localhost:8102/ready
```

On `dev`, access the UI at `http://localhost:8503` locally or `http://<server-ip>:8503` from the LAN. The tracked `compose.yaml` selects the C# stack (`noc-ifc-dev`) and isolated `./data-dev` storage. Its migrator adopts a supported Alembic `20261125_0025` database in place; back up the existing database before first startup. Log in as `admin` using the value configured in `DEFAULT_ADMIN_PASSWORD`.

---

## 3. Docker Services

### Current C# dev services

The default `compose.yaml` includes `compose.dev-c.yaml` and builds six images: the API, Worker, Webhook, web, the one-shot `migrate`, and the long-running `restore-preparer`. The `dev` project uses Docker's built-in `bridge`; the web proxy reaches the API through a host-gateway alias, while the database bind mount is shared by the backend and restore-preparer containers.

Backend images run as UID/GID `10001:10001`. Ensure `data-dev` and existing SQLite/WAL files are owned by or writable to that identity before starting the migrator.

| Service | Runtime target | Host → container | Storage |
|---------|----------------|------------------|---------|
| `migrate` | `deploy/Dockerfile.backend` target `migrator` (.NET 10), one-shot | Internal only | `./data-dev:/app/data` |
| `restore-preparer` | Same `migrator` target, `restore-worker` mode (.NET 10), queue worker | Internal only | `./data-dev:/app/data` |
| `api` | `deploy/Dockerfile.backend` target `api` (.NET 10) | `8102` → `8101` (all host interfaces) | `./data-dev:/app/data` |
| `worker` | `deploy/Dockerfile.backend` target `worker` (.NET 10) | Internal only | `./data-dev:/app/data` |
| `webhook` | `deploy/Dockerfile.backend` target `webhook` (.NET 10) | `8099` → `8100` (all host interfaces) | `./data-dev:/app/data` |
| `web` | `web/Dockerfile` (React + Nginx) | `8503` → `5173` (all host interfaces) | None |
| `web-dev` (`dev` profile) | `node:22-alpine` with Vite HMR | `5174` → `5173` (all host interfaces) | Source mount and npm volume |

API readiness is `http://localhost:8102/ready`; webhook liveness is `http://localhost:8099/health`. The API, Worker, Webhook, and restore-preparer start after the one-shot `migrate` service exits successfully. The restore-preparer polls the shared staged-package directory, decrypts and migrates queued databases, invalidates restored credentials, and stores prepared files beside their encrypted packages; it does not need Docker-socket access. Large backup upload/preparation scratch uses `/app/data` (`data-dev` on the host); allow space for the staged package, decrypted archive, and full database alongside the live DB and retained backups. `data-dev` is ignored by Git and Docker build contexts. The retired Python API, worker, webhook, root image, and Compose stack are not present on this branch.

---

## 4. Environment Variables (.env)

Create `.env` from the template and configure as needed. `.env.example` and [the environment reference](config/env_example.md) are the authoritative exhaustive variable list and source mapping; the table below is a selected deployment quick reference. Production web traffic is same-origin through Nginx; the C# Vite development service receives `VITE_API_URL` from Compose.

```bash
cp .env.example .env
```

| Variable | Required | Default | Description |
|----------|----------|---------|-------------|
| `DATABASE_URL` | No | `sqlite:////app/data/noc_fusion.db` | Optional path override for the shared SQLite database file; non-SQLite URLs are rejected |
| `DEMO_SEED_DATA` | No | `false` | Seed synthetic assets, resources, network orders, and dashboard trend history into empty tables; use only in disposable environments |
| `DEFAULT_ADMIN_PASSWORD` | First boot | `.env.example` contains a change-me placeholder; runtime default is empty | Creates the initial admin only when no users exist and the value is non-empty; replace the placeholder before startup |
| `DEFAULT_ADMIN_EMAIL` | Optional | (empty) | Trusted verified mailbox applied to the initial admin by the `migrate` service |
| `RISK_ALERT_RECIPIENTS` | For alerts | (empty) | Comma-separated email addresses for risk alerts |
| `REMEDYFORCE_TICKET_EMAIL` | For RCA | (empty) | Email target for RCA ticket dispatch |
| `NOC_NOTIFY_EMAIL` | For after-hours | (empty) | NOC team notification email |
| `NOC_ONPAGE_EMAIL` | For after-hours | (empty) | NOC on-call paging email |
| `ITNETWORK_ONPAGE_EMAIL` | For after-hours | (empty) | IT Network on-call paging email |
| `CRIME_ALERT_SMS` | For crime alerts | (empty) | SMS gateway email for crime notifications |
| `CRIME_ALERT_EMAIL` | For crime alerts | (empty) | Email destination for crime notifications |
| `SAP_STATUS_FEED_URL` | For SAP status | (empty) | SAP tenant RSS/Atom status feed; overridable in Application settings |
| `ELASTIC_URL` | Optional | (empty) | Elasticsearch endpoint reachable from API/worker containers; blank disables sync |
| `ELASTIC_API_KEY` | Optional | (empty) | Elasticsearch read-only API key |
| `ELASTIC_VERIFY_CERTS` | No | `true` | Verify Elasticsearch TLS certificates |
| `ELASTIC_CA_CERTS` | No | (empty) | Optional CA bundle path for Elasticsearch |
| `ELASTIC_REQUEST_TIMEOUT` | No | `15` | Elasticsearch request timeout in seconds |
| `ELASTIC_MAX_RESULTS` | No | `500` | Maximum results per Elastic query page |
| `WEBHOOK_HMAC_SECRET` | Optional | (empty) | Shared secret for signed SolarWinds requests |
| `WEBHOOK_SIGNATURE_HEADER` | No | `X-SolarWinds-Signature` | Webhook signature header |
| `WEBHOOK_TIMESTAMP_HEADER` | No | `X-SolarWinds-Timestamp` | Webhook timestamp header |
| `WEBHOOK_REPLAY_WINDOW_SECONDS` | No | `300` | Accepted webhook timestamp age |
| `WEBHOOK_MAX_BODY_BYTES` | No | `1048576` | Maximum webhook body size |
| `WEBSOCKET_MAX_MESSAGE_BYTES` | No | `65536` | Maximum WebSocket client message |
| `ALLOW_PRIVATE_LLM_ENDPOINTS` | No | `false` | Permit private targets for generic OpenAI-compatible connection tests; selected Ollama/vLLM providers can use validated local endpoints |
| `CORS_ORIGINS` | No | `http://localhost:8503,http://localhost:5174,http://localhost:5173` | Comma-separated allowed browser origins; the C# API applies this policy before session authentication |
| `ALLOW_UNSIGNED_WEBHOOKS` | No | `false` | Controlled webhook migration exception |
| `PUBLIC_APP_URL` | No | `http://localhost:8503` | Registration link base URL for the C# dev stack |
| `NWS_API_USER_AGENT` | No | `NOC-IFC/2.0 (https://test.weasts.net)` | Identifying User-Agent for centralized NWS API requests; set the deployed public URL, and `DEFAULT_ADMIN_EMAIL` is appended as contact when configured |
| `REGISTRATION_INVITE_TTL_HOURS` | No | `72` | Registration invite lifetime |
| `BACKUP_ENCRYPTION_ACTIVE_KEY_ID` | For backups | `primary` | Key ID used for newly created encrypted full backups |
| `BACKUP_ENCRYPTION_KEYS` | For backups | (empty) | JSON map of key IDs to 32-byte hex keys; required to create, validate, or restore packages |
| `BACKUP_MAX_BYTES` | No | `10737418240` | Maximum encrypted backup/upload size in bytes (10 GiB default, 100 GiB maximum) |

`CORS_ORIGINS` must contain the browser's exact origin, including scheme and published port (for example, `http://<server-ip>:8503`). Recreate the API after changing `.env`.

The notification-destination and Elastic variables above remain environment fallbacks. Their editable database overrides are available in **Settings > Application Settings > Notification destinations and Elastic integration** and are shared dynamically by the API and worker. Blank optional destinations disable them; reset removes the override and uses the environment value. Elastic API keys are never returned by the settings API. Local AI providers are selected in **Settings > AI & SMTP**; use endpoints reachable from the API container (for example, a Docker service name or the host gateway).

Create a random backup key with `openssl rand -hex 32`, then set `BACKUP_ENCRYPTION_KEYS` to a JSON object such as `{"primary":"<64-hex-character-key>"}`. Keep this secret outside the backup directory and deployment host; losing it makes the encrypted backups unreadable. Retain old key IDs in the JSON map through the lifetime of backups encrypted with them. Full encrypted packages for the C# dev project are stored at `./data-dev/backups`. Copy/download packages to off-host storage for disaster recovery. `.env` and environment-only credentials are never packaged.

**Example production `.env`:**

```bash
DATABASE_URL=sqlite:////app/data/noc_fusion.db
RISK_ALERT_RECIPIENTS=noc-manager@example.com,soc@example.com
REMEDYFORCE_TICKET_EMAIL=tickets@example.com
NOC_NOTIFY_EMAIL=noc-team@example.com
NOC_ONPAGE_EMAIL=noc-oncall@example.com
ITNETWORK_ONPAGE_EMAIL=network-oncall@example.com
CRIME_ALERT_SMS=gateway@sms-provider.com
DEFAULT_ADMIN_PASSWORD=Ch@ng3M3!nPr0d
```

---

## 5. Commands Reference

### C# dev Build and Run

```bash
docker compose up --build -d
```

### C# Development Mode (Vite HMR)

```bash
docker compose --profile dev up --build -d
```

The optional `web-dev` container is available on host port 5174; the static production `web` remains on 8503.

### View Logs

```bash
docker compose logs -f api       # API + WebSocket logs
docker compose logs -f worker    # Scheduler logs
docker compose logs -f web       # Frontend (nginx, no HMR)
docker compose logs -f webhook   # Webhook listener logs
docker compose logs -f           # All services
```

### Restart Services

```bash
docker compose restart api                           # API only
docker compose restart worker                        # Worker only
docker compose restart                               # All services
```

### Rebuild a Single Service

```bash
docker compose up --build -d --force-recreate api   # API
docker compose up --build -d --force-recreate web    # Frontend
docker compose up --build -d --force-recreate worker # Worker
```

### Frontend Standalone Dev (Without Docker)

```bash
cd web
npm ci
npm run dev
```

### Service Status

```bash
docker compose ps               # List running services
docker compose stats            # Live resource usage
```

### Database Operations

```bash
# Shell into the C# API container
docker compose exec api sh

# Re-run migration/seeding by hand (all database users stopped), then start them again
docker compose stop api worker webhook restore-preparer
docker compose run --rm migrate
docker compose up -d
```

---

## 6. Production Considerations

### Database

- SQLite is the supported application database. API, worker, and webhook containers must share the configured database file.
- EF Core migrations own the schema. The one-shot `migrate` service applies them before the API, Worker, and Webhook start; take an encrypted backup before upgrading.
- An existing production database created by the retired Python/Alembic stack at `20261125_0025` is adopted in place on first start. The migrator also repairs the narrowly recognized legacy shape in [Migration Compatibility](MIGRATION_COMPATIBILITY.md), preserving all existing rows. Any other schema/data shape is refused before changes.

### Reverse Proxy and TLS

For the C# stack, web port 8501 is published on host interfaces for this dev environment. For protected deployments, place nginx or a similar trusted reverse proxy in front of it; the bundled Nginx already proxies `/api/` and `/ws` to the API:

```nginx
server {
    listen 443 ssl http2;
    server_name noc.example.com;

    ssl_certificate     /etc/letsencrypt/live/noc.example.com/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/noc.example.com/privkey.pem;

    location / {
        proxy_pass http://127.0.0.1:8501;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
    }

    location /ws {
        proxy_pass http://127.0.0.1:8501/ws;
        proxy_http_version 1.1;
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection "upgrade";
        proxy_set_header Host $host;
        proxy_read_timeout 86400;
    }

    location /api {
        proxy_pass http://127.0.0.1:8501/api;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
    }
}

server {
    listen 80;
    server_name noc.example.com;
    return 301 https://$server_name$request_uri;
}
```


### Resource Limits

The worker service has a 1.5 GB memory limit by default. For production, consider adding limits to other services:

```yaml
services:
  api:
    deploy:
      resources:
        limits:
          memory: 2G
  worker:
    deploy:
      resources:
        limits:
          memory: 1.5G
```

### Resource Limits

Compose caps every service's CPU and memory (API 384 MiB / 2 CPUs, Worker 256 MiB / 1.5, Webhook 128 MiB / 0.5, migrate and restore-preparer 256 MiB / 1, web 64 MiB / 0.5) with swap disabled. Memory does not depend on database size; see [Compose resource limits](config/docker_compose.md#resource-limits) for the measurements and when to raise them. Plan host capacity for the sum of the long-running services (about 1.1 GiB and 5.5 CPUs) plus the OS page cache.

### Logging and Monitoring

- Backend logs are one UTC-timestamped line per entry, scrubbed of IP addresses, emails, phone numbers, tokens, and secret-named values by [`RedactingConsoleFormatter`](src/NocIfc.Infrastructure/Hosting/RedactingConsoleFormatter.md); the nginx access log omits client IPs, query strings, referrers, and user agents. Application events log at Information; ASP.NET Core, EF Core, and HttpClient chatter is limited to warnings. Override levels with `Logging__LogLevel__<Category>` environment variables; see [`LoggingDefaults`](src/NocIfc.Infrastructure/Hosting/LoggingDefaults.md).
- Scheduled jobs log expected failures (AI disabled, an unreachable or timed-out external feed) as one warning line; only unexpected failures are errors with a stack trace.
- Configure external log aggregation (ELK, Datadog, Splunk)
- Monitor container health via `docker compose ps` or Docker healthchecks
- Set up alerting on API `/health` endpoint
- Track database size growth over time

### Secrets Management

- Use Docker secrets or an external vault for sensitive values
- SMTP credentials, LLM API keys, and Elastic API keys may be stored as ordinary fields in the live SQLite `SystemConfig` row; they are not field-level encrypted at rest. The settings APIs do not return stored secrets. EF migration `RemoveGmailSender` drops the retired Gmail OAuth columns; revoke any previously used Gmail refresh token in the Google account, because older backups and freed SQLite pages can still contain it.
- Encrypted full-backup packages protect the database snapshot, but do not include `.env` or environment-only secrets.
- Restrict access to the SQLite data volume and `.env`, and use host-level disk encryption or an external secret store where required by policy.

---

## 7. Network Architecture

### C# dev default

Browser traffic enters the Nginx frontend on localhost port 8503. Nginx proxies `/api/` and `/ws` through the Docker host-gateway alias to API host port 8102. SolarWinds requests target localhost port 8099; API, Worker, and Webhook share `./data-dev`. Optional Vite HMR uses localhost port 5174.

**SolarWinds Integration:**

```
SolarWinds → POST http://<host>:8099/webhook/solarwinds → C# webhook → `data-dev`
```

All C# containers attach to Docker's built-in bridge network without allocating another subnet. The web container reaches the API through the `noc-ifc-dev-api` host-gateway alias; API, Worker, and Webhook share SQLite through `./data-dev`.

---

## 8. Security Notes

| Area | Current behavior | Production consideration |
|------|------------------|--------------------------|
| REST authentication | C# session middleware protects `/api/v1/*` except explicit login, registration/recovery, health, and readiness routes. Bearer tokens only; sessions expire after 24 hours and are stored as SHA-256 hashes. | Only `/ws` carries a token in its URL. The `web/nginx.conf` access log uses a `redacted` format without query strings or client IPs, and backend logs pass through [`LogRedactor`](src/NocIfc.Infrastructure/Hosting/LogRedactor.md). The nginx error log still names client addresses; keep it private. |
| Authorization | Backend authorization enforces page, tab, action, administrator, and site-type grants. The shared catalog is `contracts/permission_catalog.json`, consumed by the C# API. | Keep role grants least-privilege and verify any custom roles after upgrades. |
| Administrative routes | Administrator aliases require the administrator role; user and application settings routes use their specific permissions. | Do not expose backend ports directly to untrusted networks. |
| CORS | `CORS_ORIGINS` is an explicit origin list; the default allows the local production and development frontends. | Set only the deployed frontend origin(s). |
| WebSocket | Requires a session token and AIOps page/Active Board access; sessions and permissions are revalidated, and site data is filtered. | Prefer TLS (`wss://`) through a reverse proxy and restrict direct access to host port 8102. |
| SolarWinds webhook | HMAC and timestamp/replay checks are supported. Unsigned requests are rejected unless `ALLOW_UNSIGNED_WEBHOOKS=true`. | Configure a strong `WEBHOOK_HMAC_SECRET`; keep the unsigned exception disabled. |
| SMTP/LLM/Elastic credentials | SMTP passwords and LLM/Elastic API keys may be stored in `SystemConfig`; the live SQLite columns are not field-level encrypted. Full backup packages encrypt the database snapshot; `.env` and environment secrets stay external. | Protect the SQLite volume and backups. Define secret rotation and external secret-management requirements for the customer environment. |
| Request limits | The webhook and WebSocket have configured size limits. There is no general API rate limiter; the database-upload endpoint currently reads its upload into memory. | Add route-level rate limits and bounded upload handling before exposing the service to broad or untrusted networks. |
| Transport | The C# dev Compose publishes isolated API/webhook/web ports 8102/8099/8503 (and optional Vite 5174) on all host interfaces; TLS termination is not built in. | Restrict these development ports to trusted LAN clients with host firewall rules; terminate HTTPS before broader exposure. |
| Frontend source-IP rule | `web/nginx.conf` contains `allow 10.0.0.0/8` for workspace requests but no `deny all`; this is not an allowlist and does not block unmatched client addresses. | Enforce the intended source-network restriction at the host firewall or trusted upstream proxy. |

Set `DEFAULT_ADMIN_PASSWORD` before first boot; there is no guaranteed hard-coded production password. Review `CORS_ORIGINS`, TLS, network exposure, credential handling, and backup protection as part of each deployment.

---

## 9. Troubleshooting

| Symptom | Likely Cause | Resolution |
|---------|-------------|-----------|
| `migrate` exited 1; hosts not started | Unsupported Alembic revision, schema mismatch, or failed EF migration | Preserve the database, read `docker compose logs migrate` (it lists schema differences), and follow [Migration Compatibility](MIGRATION_COMPATIBILITY.md); do not edit `alembic_version` or `__EFMigrationsHistory` |
| LLM timeout / errors | Wrong endpoint or model | Verify LLM endpoint URL and API key in Settings > AI & SMTP |
| WebSocket not connecting | API container issue or port conflict | Check `docker compose logs api` for startup errors |
| Emails not sending | SMTP misconfiguration | Verify SMTP settings in Settings > AI & SMTP |
| No articles / feeds | Scheduler not running or no sources | Check `docker compose logs worker`; add RSS sources in Settings |
| Scores all zero | Keywords not seeded | Check API/worker startup logs; conditional keyword seeding runs after migrations |
| Frontend blank screen | Build cache issue | `docker compose up --build -d --force-recreate web` |
| Webhook returns 500 | Invalid SolarWinds payload | Check payload format matches expected schema |
| Worker memory spike | Large feed batch | Increase memory limit or reduce `chunk_size` |
| Port conflict on 8102 | Another process using the C# API host port | `lsof -i :8102` to identify the process |
| Required table/column missing | Migration failed or legacy schema is inconsistent | Back up the database, inspect startup migration logs, resolve the reported issue, and restart the backend |

**Log locations:**

```bash
# All service logs
docker compose logs api worker webhook web

# Last 100 lines
docker compose logs --tail=100 api

# Follow logs in real time
docker compose logs -f api worker
```

---

## Appendix: Upgrade Procedure

```bash
# 1. Create a manual encrypted full backup in Settings > Backup & Restore.
#    Download/copy it to protected off-host storage and verify the file exists.

# 2. Pull latest code
git pull origin <branch>

# 3. Rebuild and restart all services
docker compose up --build -d

# 4. Verify deployment
docker compose ps
curl http://localhost:8102/health
docker compose logs --tail=30 worker
```

The weekly encrypted full backup is scheduled for Sunday 00:00 `America/Chicago` and the latest three scheduled copies are retained. Manual snapshots are not automatically pruned. Restore is a maintenance-window operation; follow the staged offline procedure in [Maintenance](MAINTENANCE.md#restore-and-disaster-recovery). Settings JSON exports are partial migration tools, not a substitute for an encrypted full backup.

**Post-upgrade checklist:**

- Verify API health endpoint returns 200
- Check worker logs for scheduler job initialization
- Confirm WebSocket connects in browser (developer console)
- Test a SolarWinds webhook POST
- Verify frontend loads and login works
