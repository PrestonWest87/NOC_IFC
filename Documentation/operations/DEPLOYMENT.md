# NOC Intelligence Fusion Center — Enterprise Deployment Guide

> This guide documents the `main` production topology. On `dev`, use [Getting Started](../guides/GETTING_STARTED.md) and [the dev Compose reference](../config/docker_compose.md); the dev stack uses `noc-ifc-dev`, `./data-dev`, and ports 8102/8099/8503/5174. Keep main's `./data` and production Compose layout separate.

## 1. Prerequisites

| Requirement | Details |
|-------------|---------|
| Docker Engine | v24.0+ with Docker Compose v2 (`docker compose`) |
| Git | v2.30+ for repository cloning |
| RAM | Minimum 2 GB available (4 GB+ recommended for production) |
| Disk | Minimum 10 GB free (20 GB+ recommended for data retention) |
| LLM Endpoint | Optional OpenAI-compatible or local Ollama endpoint; required only for AI-generated features |
| Network | Main C# host ports 8100, 8101, 8501, and optionally 5173 must be available |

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
mkdir -p data
sudo chown -R 10001:10001 data
sudo chmod u+rwx data

# Build and start: `migrate` creates/migrates/seeds the database (requires DEFAULT_ADMIN_PASSWORD
# for a new database), then the C# services start
./compose-main.sh up --build -d

# Verify services are running
./compose-main.sh ps

# Test API readiness
curl http://localhost:8101/ready
```

On `main`, access the UI at `http://localhost:8501` locally or `http://<server-ip>:8501` from the LAN. The tracked `compose.yaml` selects the C# production stack (`noc_ifc`) and `./data` storage. Its migrator adopts a supported Alembic `20261125_0025` database in place; back up the existing production database before startup. Log in as `admin` using the value configured in `DEFAULT_ADMIN_PASSWORD`.

---

## 3. Docker Services

### Main C# production services

The default `compose.yaml` includes `compose.dev-c.yaml` (a retained filename) and builds the API, Worker, Webhook, Fiber Gateway, web, one-shot `migrate`, and long-running `restore-preparer`. Main defaults to project `noc_ifc`, Docker's built-in `bridge`, `./data` storage, and the host ports shown below. Use `./compose-main.sh` for all Compose commands; it forces project `noc_ifc` even if `.env` carries a dev project name. Nginx reaches the API through a host-gateway alias. Main-specific `NOC_MAIN_*` settings prevent generic dev `.env` values from redirecting main's storage or ports; see [Compose settings](../config/env_example.md#compose-settings).

Backend images run as UID/GID `10001:10001`. Ensure `data` and existing SQLite/WAL files are owned by or writable to that identity before starting the migrator.

| Service | Runtime target | Host → container | Storage |
|---------|----------------|------------------|---------|
| `migrate` | `deploy/Dockerfile.backend` target `migrator` (.NET 10), one-shot | Internal only | `./data:/app/data` |
| `restore-preparer` | Same `migrator` target, `restore-worker` mode (.NET 10), queue worker | Internal only | `./data:/app/data` |
| `api` | `deploy/Dockerfile.backend` target `api` (.NET 10) | `8101` → `8101` (all host interfaces) | `./data:/app/data` |
| `worker` | `deploy/Dockerfile.backend` target `worker` (.NET 10) | Internal only | `./data:/app/data` |
| `webhook` | `deploy/Dockerfile.backend` target `webhook` (.NET 10) | `8100` → `8100` (all host interfaces) | `./data:/app/data` |
| `fiber-gateway` | `deploy/Dockerfile.backend` target `fiber-gateway` (.NET 10) | None: joins the `api` container's network namespace (`network_mode: service:api`) and binds `127.0.0.1:8103` | None |
| `web` | `web/Dockerfile` (React + Nginx) | `8501` → `5173` (all host interfaces) | None |
| `web-dev` (`dev` profile) | `node:22-alpine` with Vite HMR | `5173` → `5173` (all host interfaces) | Source mount and npm volume |

The fiber gateway gets only `FIBER_GATEWAY_TOKEN` (no `.env`, no data volume); the API reaches it at `FIBER_GATEWAY_URL` (`http://127.0.0.1:8103`). Set the same token for both through the production `.env`; without it the Fiber Incident Console map and route tracing report the gateway unavailable. If the API container restarts, the gateway exits and restarts inside the API's new namespace. API readiness is `http://localhost:8101/ready`; webhook liveness is `http://localhost:8100/health`. The API, Worker, Webhook, and restore-preparer start after the one-shot `migrate` service exits successfully. The restore-preparer polls the staged-package directory, decrypts and migrates queued databases, invalidates restored credentials, and stores prepared files beside their encrypted packages; it does not need Docker-socket access. Large backup upload/preparation scratch uses `/app/data` (`data` on the host); allow space alongside the live database and retained backups. The retired Python API, worker, webhook, root image, and Compose stack are not present.

---

## 4. Environment Variables (.env)

Create `.env` from the template and configure as needed. `.env.example` is the template. Production web traffic is same-origin through Nginx; the C# Vite development service receives `VITE_API_URL` from Compose.

```bash
cp .env.example .env
```

Every variable, whether it is required, its default, and which host reads it are listed in [the environment reference](../config/env_example.md). For a first start you need `DEFAULT_ADMIN_PASSWORD` (new database only) and, to use backups, `BACKUP_ENCRYPTION_KEYS`.

Set `NOC_MAIN_CORS_ORIGINS` to the browser's exact origin, including scheme and published port (for example, `http://<server-ip>:8501`). Compose passes it to the API as `CORS_ORIGINS`. Recreate the API after changing `.env`.

Notification-destination, crime-alert, and SAP tenant-feed variables remain environment fallbacks. Their editable database overrides are available in **Settings > Application Settings** and are shared dynamically by the API and worker. Blank optional destinations disable them; reset removes the override and uses the environment value. Local AI providers are selected in **Settings > AI & SMTP**; use endpoints reachable from the API container (for example, a Docker service name or the host gateway).

### Microsoft Entra sign-in

To enable Microsoft SSO, configure **Settings > Administration > Auth** or set all four `MICROSOFT_ENTRA_*` environment fallbacks together. Register a **single-tenant** Entra web application and add the exact callback URI (the API callback path is `/api/v1/auth/microsoft/callback`). The callback must use the same public origin as the SPA because the API returns to its hash route and sets a browser-bound handoff cookie. Use the public HTTPS origin in production; only localhost development may use HTTP. Database-managed Auth settings override environment values until **Use environment settings** is selected; restart the API after changing or resetting settings. The client secret is never returned by the API, but the live SQLite database does not field-encrypt it. Restrict access to the data volume and use encrypted IFC backups; keep `.env` and secret-store values outside version control, and rotate the client secret before expiration. Existing NOC users link once by confirming their local username and password; SSO does not provision users or copy Entra roles.

Create a random backup key with `openssl rand -hex 32`, then set `BACKUP_ENCRYPTION_KEYS` to a JSON object such as `{"primary":"<64-hex-character-key>"}`. Keep this secret outside the backup directory and deployment host; losing it makes the encrypted backups unreadable. Retain old key IDs in the JSON map through the lifetime of backups encrypted with them. Full encrypted packages for the main project are stored at `./data/backups`. Copy/download packages to off-host storage for disaster recovery. `.env` and environment-only credentials are never packaged.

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

### C# Production Build and Run

```bash
./compose-main.sh up --build -d
```

### C# Development Mode (Vite HMR)

```bash
./compose-main.sh --profile dev up --build -d
```

The optional `web-dev` container is available on host port 5173; the static production `web` remains on 8501.

### View Logs

```bash
./compose-main.sh logs -f api       # API + WebSocket logs
./compose-main.sh logs -f worker    # Scheduler logs
./compose-main.sh logs -f web       # Frontend (nginx, no HMR)
./compose-main.sh logs -f webhook   # Webhook listener logs
./compose-main.sh logs -f           # All services
```

### Restart Services

```bash
./compose-main.sh restart api                           # API only
./compose-main.sh restart worker                        # Worker only
./compose-main.sh restart                               # All services
```

### Rebuild a Single Service

```bash
./compose-main.sh up --build -d --force-recreate api fiber-gateway   # API (the gateway shares its network, so recreate it too)
./compose-main.sh up --build -d --force-recreate web    # Frontend
./compose-main.sh up --build -d --force-recreate worker # Worker
```

### Frontend Standalone Dev (Without Docker)

```bash
cd web
npm ci
npm run dev
```

### Service Status

```bash
./compose-main.sh ps               # List running services
./compose-main.sh stats            # Live resource usage
```

### Database Operations

```bash
# Shell into the C# API container
./compose-main.sh exec api sh

# Re-run migration/seeding by hand (all database users stopped), then start them again
./compose-main.sh stop api worker webhook restore-preparer
./compose-main.sh run --rm migrate
./compose-main.sh up -d
```

---

## 6. Production Considerations

### Database

- SQLite is the supported application database. API, worker, and webhook containers must share the configured database file.
- EF Core migrations own the schema. The one-shot `migrate` service applies them before the API, Worker, and Webhook start; take an encrypted backup before upgrading.
- An existing production database created by the retired Python/Alembic stack at `20261125_0025` is adopted in place on first start. The migrator also repairs the narrowly recognized legacy shape in [Migration Compatibility](../reference/MIGRATION_COMPATIBILITY.md), preserving all existing rows. Any other schema/data shape is refused before changes.

### Reverse Proxy and TLS

For the C# stack on `main`, web port 8501 is published on host interfaces. For protected deployments, place nginx or a similar trusted reverse proxy in front of it; the bundled Nginx already proxies `/api/` and `/ws` to the API:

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

### Logging and Monitoring

- Configure external log aggregation (ELK, Datadog, Splunk)
- Monitor container health via `./compose-main.sh ps` or Docker healthchecks
- Set up alerting on API `/health` endpoint
- Track database size growth over time

### Secrets Management

- Use Docker secrets or an external vault for sensitive values
- SMTP credentials, LLM API keys, and the SQL Server read-only password may be stored as ordinary fields in the live SQLite `SystemConfig` row; they are not field-level encrypted at rest. The settings APIs do not return stored secrets. EF migration `RemoveGmailSender` drops the retired Gmail OAuth columns; revoke any previously used Gmail refresh token in the Google account, because older backups and freed SQLite pages can still contain it.
- Encrypted full-backup packages protect the database snapshot, but do not include `.env` or environment-only secrets.
- Restrict access to the SQLite data volume and `.env`, and use host-level disk encryption or an external secret store where required by policy.

---

## 7. Network Architecture

### Main C# production default

Browser traffic enters the Nginx frontend on localhost port 8501. Nginx proxies `/api/` and `/ws` through the Docker host-gateway alias to API host port 8101. SolarWinds requests target localhost port 8100; API, Worker, and Webhook share `./data`. Optional Vite HMR uses localhost port 5173.

**SolarWinds Integration:**

```
SolarWinds → POST http://<host>:8100/webhook/solarwinds → C# webhook → `data`
```

All C# containers attach to Docker's built-in bridge network without allocating another subnet. The web container reaches the API through the `noc-ifc-api` host-gateway alias; API, Worker, and Webhook share SQLite through `./data`.

---

## 8. Security Notes

| Area | Current behavior | Production consideration |
|------|------------------|--------------------------|
| REST authentication | C# session middleware protects `/api/v1/*` except explicit login, registration/recovery, Microsoft SSO, health, and readiness routes. Protected API calls use bearer sessions, expire after 24 hours, and store SHA-256 token hashes. Optional Entra code flow stores neither Microsoft tokens nor email-based account matches. | Only `/ws` carries a NOC session token in its URL, and `web/nginx.conf` logs `/ws` by default; turn its access log off if logs are shared. |
| Authorization | Backend authorization enforces page, tab, action, administrator, and site-type grants. The shared catalog is `contracts/permission_catalog.json`, consumed by the C# API. | Keep role grants least-privilege and verify any custom roles after upgrades. |
| Administrative routes | Administrator aliases require the administrator role; user and application settings routes use their specific permissions. | Do not expose backend ports directly to untrusted networks. |
| CORS | `CORS_ORIGINS` is an explicit origin list; the default allows the local production and development frontends. | Set only the deployed frontend origin(s). |
| WebSocket | Requires a session token and AIOps page/Active Board access; sessions and permissions are revalidated, and site data is filtered. | Prefer TLS (`wss://`) through a reverse proxy and restrict direct access to host port 8101. |
| SolarWinds webhook | HMAC and timestamp/replay checks are supported. Unsigned requests are rejected unless `ALLOW_UNSIGNED_WEBHOOKS=true`. | Configure a strong `WEBHOOK_HMAC_SECRET`; keep the unsigned exception disabled. |
| Application and SQL Server credentials | SMTP passwords, LLM API keys, and the SQL Server read-only login password may be stored in `SystemConfig`; the live SQLite columns are not field-level encrypted. Full backup packages encrypt the database snapshot; `.env` and environment secrets stay external. The SQL account itself must be restricted to read-only database permissions. | Protect the SQLite volume and backups. Define secret rotation and external secret-management requirements for the customer environment. |
| Request limits | The webhook and WebSocket have configured size limits. There is no general API rate limiter; the database-upload endpoint currently reads its upload into memory. | Add route-level rate limits and bounded upload handling before exposing the service to broad or untrusted networks. |
| Transport | The main C# Compose publishes API/webhook/web ports 8101/8100/8501 (and optional Vite 5173) on all host interfaces; TLS termination is not built in. | Restrict host ports with firewall rules; terminate HTTPS before broader exposure. |
| Frontend source-IP rule | `web/nginx.conf` contains `allow 10.0.0.0/8` for workspace requests but no `deny all`; this is not an allowlist and does not block unmatched client addresses. | Enforce the intended source-network restriction at the host firewall or trusted upstream proxy. |

Set `DEFAULT_ADMIN_PASSWORD` before first boot; there is no guaranteed hard-coded production password. Review `CORS_ORIGINS`, TLS, network exposure, credential handling, and backup protection as part of each deployment.

---

## 9. Troubleshooting

| Symptom | Likely Cause | Resolution |
|---------|-------------|-----------|
| `migrate` exited 1; hosts not started | Unsupported Alembic revision, schema mismatch, or failed EF migration | Preserve the database, read `./compose-main.sh logs migrate` (it lists schema differences), and follow [Migration Compatibility](../reference/MIGRATION_COMPATIBILITY.md); do not edit `alembic_version` or `__EFMigrationsHistory` |
| LLM timeout / errors | Wrong endpoint or model | Verify LLM endpoint URL and API key in Settings > AI & SMTP |
| WebSocket not connecting | API container issue or port conflict | Check `./compose-main.sh logs api` for startup errors |
| Emails not sending | SMTP misconfiguration | Verify SMTP settings in Settings > AI & SMTP |
| No articles / feeds | Scheduler not running or no sources | Check `./compose-main.sh logs worker`; add RSS sources in Settings |
| Scores all zero | Keywords not seeded | Check API/worker startup logs; conditional keyword seeding runs after migrations |
| Frontend blank screen | Build cache issue | `./compose-main.sh up --build -d --force-recreate web` |
| Webhook returns 500 | Invalid SolarWinds payload | Check payload format matches expected schema |
| Worker memory spike | Large feed batch | Increase memory limit or reduce `chunk_size` |
| Port conflict on 8101 | Another process using the C# API host port | `lsof -i :8101` to identify the process |
| Required table/column missing | Migration failed or legacy schema is inconsistent | Back up the database, inspect startup migration logs, resolve the reported issue, and restart the backend |

**Log locations:**

```bash
# All service logs
./compose-main.sh logs api worker webhook web

# Last 100 lines
./compose-main.sh logs --tail=100 api

# Follow logs in real time
./compose-main.sh logs -f api worker
```

---

## Appendix: Upgrade Procedure

```bash
# 1. Create a manual encrypted full backup in Settings > Backup & Restore.
#    Download/copy it to protected off-host storage and verify the file exists.

# 2. Pull latest code
git pull origin <branch>

# 3. Rebuild and restart all services
./compose-main.sh up --build -d

# 4. Verify deployment
./compose-main.sh ps
curl http://localhost:8101/health
./compose-main.sh logs --tail=30 worker
```

The weekly encrypted full backup is scheduled for Sunday 00:00 `America/Chicago` and the latest three scheduled copies are retained. Manual snapshots are not automatically pruned. Restore is a maintenance-window operation; follow the staged offline procedure in [Maintenance](MAINTENANCE.md#restore-and-disaster-recovery). Settings JSON exports are partial migration tools, not a substitute for an encrypted full backup.

**Post-upgrade checklist:**

- Verify API health endpoint returns 200
- Check worker logs for scheduler job initialization
- Confirm WebSocket connects in browser (developer console)
- Test a SolarWinds webhook POST
- Verify frontend loads and login works
