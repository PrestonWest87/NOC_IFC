# C# Compose Topology — `main`

The main checkout's `compose.yaml` includes `compose.dev-c.yaml` (a retained filename) and defaults to the production project `noc_ifc`, host data directory `./data`, and API/webhook/web/Vite host ports 8101/8100/8501/5173. It includes the `fiber-gateway` sidecar, which has no host port or data mount.

Compose gives `COMPOSE_PROJECT_NAME` in `.env` precedence over the YAML `name:`. Use `./compose-main.sh` for all Compose commands on `main`; it passes `-p noc_ifc`, so a dev `.env` cannot make main reuse the dev project. Main also uses `NOC_MAIN_*` variables so generic dev settings (`NOC_DATA_DIR`, `NOC_API_PORT`, etc.) cannot redirect its database or published ports. The service `env_file: .env` still supplies application configuration and secrets; use production values for those. The `.env` file is not tracked and survives branch switches.

```dotenv
COMPOSE_PROJECT_NAME=noc_ifc
NOC_MAIN_DATA_DIR=./data
NOC_MAIN_API_PORT=8101
NOC_MAIN_WEBHOOK_PORT=8100
NOC_MAIN_WEB_PORT=8501
NOC_MAIN_VITE_PORT=5173
NOC_MAIN_CORS_ORIGINS=http://localhost:8501,http://localhost:5173
NOC_MAIN_PUBLIC_APP_URL=http://localhost:8501
```

These are also listed in [`.env.example`](env_example.md#compose-settings). `compose.yaml` declares the project name as a default; the helper explicitly fixes it when a stale `.env` overrides that default.

| Service | Build target | Host port (default) | Storage |
|---|---|---:|---|
| `migrate` (one-shot) | `deploy/Dockerfile.backend:migrator` | Internal | `./data:/app/data` |
| `restore-preparer` (queue worker) | `deploy/Dockerfile.backend:migrator` (`restore-worker`) | Internal | `./data:/app/data` |
| `api` | `deploy/Dockerfile.backend:api` | `8101` (container 8101) | `./data:/app/data` |
| `worker` | `deploy/Dockerfile.backend:worker` | Internal | `./data:/app/data` |
| `webhook` | `deploy/Dockerfile.backend:webhook` | `8100` (container 8100) | `./data:/app/data` |
| `fiber-gateway` | `deploy/Dockerfile.backend:fiber-gateway` | None; API network namespace only | None |
| `web` | `web/Dockerfile` | `8501` (container 5173) | None |
| `web-dev` (`dev` profile) | `node:22-alpine` | `5173` (container 5173) | `./web` and named node_modules volume |

Services use Docker's built-in `bridge` network. Nginx and Vite reach the API through the `noc-ifc-api` host-gateway alias. Backend services share the main checkout's `./data` bind mount; it is separate from the dev checkout's `./data-dev`.

Backend images run as UID/GID `10001:10001`; the bound data directory and existing SQLite/WAL files must be writable by that identity. `TMPDIR` and `ASPNETCORE_TEMP` point at `/app/data`; backup staging uses `/app/data/backups/staged`.

```bash
mkdir -p data
sudo chown -R 10001:10001 data
sudo chmod u+rwx data
./compose-main.sh config
./compose-main.sh up --build -d
./compose-main.sh --profile dev up --build -d
```

`migrate` runs on every `up` with `restart: "no"`. It adopts v2.0.0-final databases at Alembic `20261125_0025`; older revisions must first be upgraded with v2.0.0-final. `restore-preparer` polls the staged-package queue and prepares uploads without Docker-socket access. The API, Worker, Webhook, and preparer depend on `migrate` completing successfully. For offline restore, first stop all database users, including the preparer: `./compose-main.sh stop api worker webhook restore-preparer`; then run `./compose-main.sh run --rm migrate restore <package> --maintenance-confirmed`.
