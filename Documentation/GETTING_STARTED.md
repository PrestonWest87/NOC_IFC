# NOC Intelligence Fusion Center — Getting Started Guide

On `main`, the tracked `compose.yaml` includes the legacy-named `compose.dev-c.yaml` and launches the v3.0.0 C# runtime with v2.0.0-final's `./data` path and ports. The Python runtime and migration tooling have been removed; the C# `migrate` service creates/adopts/migrates and seeds the database.

## Prerequisites

| Requirement | Minimum | Recommended |
|-------------|---------|-------------|
| Docker Engine | v24.0+ | Latest supported release |
| Docker Compose | v2.20+ | Latest supported release |
| RAM | 4 GB | 8 GB |
| Disk (SSD) | 10 GB | 15 GB |
| CPU Cores | 2 | 4 |
| OS | Linux (recommended), macOS, Windows WSL2 | Linux x86_64 |

---

## Quick Start (5 Minutes)

### 1. Clone and Configure

```bash
git clone <repository-url> noc-ifc
cd noc-ifc
cp .env.example .env
```

Edit `.env` and replace the `DEFAULT_ADMIN_PASSWORD` placeholder before continuing. The `migrate` service creates the initial administrator on first start.

### 2. Build and Launch

```bash
mkdir -p data
sudo chown -R 10001:10001 data
sudo chmod u+rwx data
docker compose up --build -d
```

Compose does not create the data directory; create it once. On every start the one-shot `migrate` service creates the database if it is missing (mode `0600`, requires `DEFAULT_ADMIN_PASSWORD`), adopts an Alembic `20261125_0025` database in place, applies pending EF migrations, and seeds missing defaults. Upgrade older Alembic revisions with v2.0.0-final before switching to v3.0.0. Back up `data` and stop prior writers before the upgrade. Backend services run as UID/GID `10001:10001`; `data` and existing SQLite/WAL files must be writable by that identity. The API, Worker, Webhook, and restore-preparer start only after migration succeeds. The default Compose project is `noc_ifc`:

- **`migrate`** — one-shot C# database migration/seeding; exits when done
- **`restore-preparer`** — long-running migrator worker for staged backup preparation; no Docker socket
- **`api`** — C# REST/WebSocket backend on host port 8101 (container port 8101)
- **`worker`** — C# background scheduler
- **`webhook`** — C# SolarWinds gateway on host port 8100 (container port 8100)
- **`web`** — React frontend exposed on host port 8501 (container port 5173)

### 3. Access the Application

Open **http://localhost:8501** locally or **http://<server-ip>:8501** from the LAN.

`DEFAULT_ADMIN_EMAIL` is optional; it bootstraps a verified recovery/reviewer address. If the bootstrap admin already exists without a verified email, configuring this value and rerunning `docker compose up -d` (which reruns `migrate`) will attach and verify it; a matching pending initial recovery-email request will be completed. The database creates the `admin` user only when no users exist and the password value is non-empty. There is no guaranteed hard-coded default password.

### 4. Verify It's Running

```bash
# Check all containers are up
docker compose ps

# Check API readiness
curl http://localhost:8101/ready

# Check worker logs (data ingestion should start immediately)
docker compose logs -f worker

# View frontend logs
docker compose logs -f web
```

---

## Development Setup

For containerized Vite hot reload alongside the production web service:

```bash
docker compose --profile dev up --build -d
```

Open `http://localhost:5173`; the production `web` service remains available on host port 8501.

### Standalone Frontend Development

```bash
cd web
npm ci
npm run dev
```

This starts Vite on port 5173 with `/api` and `/ws` proxied to the C# API at `http://localhost:8101`.

### Serena MCP for Code Navigation

The repository includes `.serena/project.yml` (C# and TypeScript language servers) and `.opencode/opencode.jsonc` (the project-local Serena MCP server registration). Install Serena once per workstation and initialize its user-level configuration:

```bash
uv tool install --python 3.13 serena-agent
serena init
```

The C# language server requires the .NET 10 SDK selected by the repository's `global.json`, and `dotnet` must be on the environment `PATH` when OpenCode starts. For a per-user SDK install under `~/.dotnet`, set `DOTNET_ROOT` and add that directory to `PATH` before launching OpenCode. Open the repository root in OpenCode; after changing config files or installing Serena, restart OpenCode to load the MCP server. Serena's project cache, logs, memories, and local overrides are ignored by Git.

---

## Environment Configuration

The checked-in `.env.example` is the complete environment template, and [the environment reference](config/env_example.md) maps each variable to its reader and purpose. The API, Worker, and Webhook load `.env` through Docker Compose. The C# API honors `CORS_ORIGINS`; the `web-dev` Vite server uses the Compose `VITE_API_URL` value for its development proxy, while production serves a static bundle and proxies same-origin `/api/` and `/ws` requests through Nginx.

Every variable, its default, and its reader are in [the environment reference](config/env_example.md). For a first local start, set `DEFAULT_ADMIN_PASSWORD` before the first `docker compose up`; everything else is optional. `DATABASE_URL` must be an absolute `sqlite:///` path (default `sqlite:////app/data/noc_fusion.db`).

### SMTP Configuration

Configure SMTP and LLM settings in the Settings page (AI & SMTP tab). Choose an OpenAI-compatible, Ollama OpenAI-compatible, Ollama native, or vLLM provider. The connection test uses the selected protocol. Local model URLs must be reachable from the API container; use the Docker service name or host gateway instead of container-local `localhost`.

The SMTP Broadcast panel configures the SMTP relay used for all IFC email. Enable it, save, and send a test email.

Configure alert destinations and Elastic settings in Settings > Application Settings > Notification destinations and Elastic integration. These values are stored in the shared `SystemConfig` row and apply to the API and worker without a restart. The environment variables listed above remain supported as defaults until a database override is saved; “Reset to environment” removes overrides. The Elastic API key is write-only in the UI. SMTP and LLM settings remain application settings in `SystemConfig`:

| Field | Example |
|-------|---------|
| SMTP Server | `smtp.office365.com` |
| SMTP Port | `587` |
| SMTP Username | `noc@aecc.com` |
| SMTP Password | (relay credential, if required) |
| SMTP Sender | `noc@aecc.com` |
| SMTP Fallback Recipient | `team@aecc.com` (used only when a send has no recipient) |

### LLM Configuration

Configure AI in the Settings page (AI & SMTP tab):

| Field | Example |
|-------|---------|
| LLM Endpoint | `https://api.openai.com/v1` |
| LLM API Key | `sk-...` |
| LLM Model | `gpt-4o-mini` |
| Active | Toggle on |

---

## Docker Commands Reference

### Service Management

| Command | Description |
|---------|-------------|
| `docker compose up --build -d` | Build and start all services (production) |
| `docker compose --profile dev up --build -d` | Start with Vite HMR (development) |
| `docker compose down` | Stop all services |
| `docker compose restart api` | Restart API only |
| `docker compose restart worker` | Restart scheduler only |

### Logs

| Command | Description |
|---------|-------------|
| `docker compose logs -f api` | Follow API logs |
| `docker compose logs -f worker` | Follow scheduler logs |
| `docker compose logs -f webhook` | Follow webhook gateway logs |
| `docker compose logs -f web` | Follow frontend/nginx logs |
| `docker compose logs --tail=200` | View last 200 lines of all services |

### Rebuilds

| Command | Description |
|---------|-------------|
| `docker compose up --build -d api` | Rebuild API after backend code changes |
| `docker compose up --build -d --force-recreate web` | Rebuild frontend (production) after frontend changes |
| `docker compose restart web` | Refresh nginx DNS cache after API restart |

### Database

| Command | Description |
|---------|-------------|
| `docker compose up -d` | Runs `migrate` (create/adopt/migrate + seed), then starts the hosts once it succeeds |
| `docker compose logs migrate` | Show what the last migration run applied or why it refused |
| `docker compose stop api worker webhook restore-preparer && docker compose run --rm migrate` | Re-run migration/seeding by hand with all database users stopped |
| `docker compose stop api worker webhook restore-preparer && docker compose run --rm migrate restore /app/data/backups/<file>.nocbackup --maintenance-confirmed` | Offline restore of an encrypted backup (all database users stopped); Python-era `20261125_0025` packages are adopted automatically |
| `dotnet ef migrations add <Name> --project src/NocIfc.Infrastructure --startup-project src/NocIfc.Infrastructure --output-dir Persistence/EntityFramework/Migrations` | Create a schema migration after changing the EF model |

---

## Webhook Configuration

Configure your ITSM monitoring tool to send signed alerts to the default C# gateway:

```
POST http://<your-host>:8100/webhook/solarwinds
Content-Type: application/json
```

The C# gateway accepts signed SolarWinds-style JSON payloads, normalizes them, and persists alerts for AIOps correlation. `WEBHOOK_HMAC_SECRET` is required unless `ALLOW_UNSIGNED_WEBHOOKS=true`; unsigned requests otherwise receive 503. See [Webhook Gateway](WEBHOOK.md) for payload mappings and signature format.

### Testing the Webhook

Use a SolarWinds sender configured with the same `WEBHOOK_HMAC_SECRET`, or run the signature and persistence fixtures in `qa/NocIfc.Api.Tests/WebhookGatewayTests.cs`. Do not enable unsigned requests on a network-facing webhook.

---

## Troubleshooting

### Container Won't Start

```bash
# Check container logs
docker compose logs api

# Check for main Compose port conflicts
lsof -i :8101
lsof -i :8100
lsof -i :8501
lsof -i :5173

# Verify .env exists
ls -la .env
```

### No Data Appearing

```bash
# Check scheduler is running
docker compose logs -f worker

# Verify feeds are active (check Settings > RSS Sources)
# Only scheduler registry entries marked startup_run run at boot; the rest wait for their configured schedule.
# See SCHEDULER.md for the current startup-run list and schedule defaults.

# Check isolated C# database exists
ls -la data/noc_fusion.db
```

### Database Errors

```bash
# Preserve the database and inspect the migration failure first.
docker compose logs --tail=300 migrate
docker compose logs --tail=300 api

# The hosts never migrate; after resolving the reported issue, rerun the migrate service:
docker compose up -d
```

Do not delete the database to recover a migration error. Full reset is destructive and only appropriate when all application data may be discarded; create a verified backup first. For older schema support and fail-closed migration behavior, see [Migration Compatibility](MIGRATION_COMPATIBILITY.md).

### WebSocket Not Connecting

```bash
# Verify API is running
curl http://localhost:8101/health

# Check for proxy configuration in nginx/vite
# Production: Nginx proxies /ws through the C# API host-gateway alias at port 8101
# Standalone Vite: vite.config.ts proxies /ws to ws://localhost:8101
```

### Frontend Shows Blank Screen

```bash
# Check browser console for errors
# For production container, rebuild after frontend changes:
docker compose up --build -d --force-recreate web

# For dev profile, the volume mount picks up changes automatically
```

---

## Security Notes

1. **Change default credentials immediately** in production:
   - Login as admin, navigate to Settings > Users & Roles
   - Change the admin password
   - Create individual user accounts

2. **Network isolation**: Main ports are published on host interfaces for the v2-compatible deployment. Keep them on a trusted network and restrict access with firewall/reverse-proxy rules.

3. **Secrets management**: Session tokens are database-backed, while integration settings are supplied through the supported environment variables and Settings UI. Keep `.env` out of version control and use a secret manager in production.

4. **HTTPS**: Use a reverse proxy (nginx, Caddy, Traefik) for TLS termination in production.

5. **Database**: The application uses SQLite. Back up the shared database file before upgrades or restores.
