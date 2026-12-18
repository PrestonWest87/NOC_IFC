# C# Compose Topology

On `dev`, the tracked `compose.yaml` includes `compose.dev-c.yaml` (a retained filename) and defaults to an isolated stack: project `noc-ifc-dev`, data directory `./data-dev`, and API/webhook/web/Vite host ports 8102/8099/8503/5174. The `.env` file may override these values. The `main` branch retains its production Compose defaults; do not point either stack at the other branch's data directory.

```bash
COMPOSE_PROJECT_NAME=noc-ifc-dev
NOC_DATA_DIR=./data-dev
NOC_API_PORT=8102
NOC_WEBHOOK_PORT=8099
NOC_WEB_PORT=8503
NOC_VITE_PORT=5174
CORS_ORIGINS=http://localhost:8503,http://localhost:5174
PUBLIC_APP_URL=http://localhost:8503
```

These are the `dev` Compose defaults and are also listed in [`.env.example`](env_example.md#compose-settings). Since `.env` persists across branch switches, review its project name, data directory, and port overrides before starting another checkout.

| Service | Build target | Host port (default) | Storage |
|---|---|---:|---|
| `migrate` (one-shot) | `deploy/Dockerfile.backend:migrator` | Internal | `${NOC_DATA_DIR}:/app/data` |
| `restore-preparer` (queue worker) | `deploy/Dockerfile.backend:migrator` (`restore-worker`) | Internal | `${NOC_DATA_DIR}:/app/data` |
| `api` | `deploy/Dockerfile.backend:api` | `NOC_API_PORT` (8102; container 8101) | `${NOC_DATA_DIR}:/app/data` |
| `worker` | `deploy/Dockerfile.backend:worker` | Internal | `${NOC_DATA_DIR}:/app/data` |
| `webhook` | `deploy/Dockerfile.backend:webhook` | `NOC_WEBHOOK_PORT` (8099; container 8100) | `${NOC_DATA_DIR}:/app/data` |
| `web` | `web/Dockerfile` | `NOC_WEB_PORT` (8503; container 5173) | None |
| `web-dev` (`dev` profile) | `node:22-alpine` | `NOC_VITE_PORT` (5174; container 5173) | `./web` and named node_modules volume |

All services use Docker's built-in `bridge` network. Nginx and Vite reach the API through the `noc-ifc-api` host-gateway alias on the API's host port: Compose passes `NOC_API_PORT` to the `web` container, whose Nginx template fills it in at startup, and sets `VITE_API_URL` for `web-dev`. Backend services read `.env`; `CORS_ORIGINS` defaults to `http://localhost:8503,http://localhost:5174` and `PUBLIC_APP_URL` to `http://localhost:8503` when unset.

Backend images run as UID/GID `10001:10001`; the bound data directory and existing SQLite/WAL files must be writable by that identity. `TMPDIR` and `ASPNETCORE_TEMP` point at `/app/data` so large temporary files use the data mount instead of the container's small writable layer. Backup staging writes its scratch files under `/app/data/backups/staged` either way.

```bash
docker compose config
docker compose up --build -d
docker compose --profile dev up --build -d
```

`migrate` runs on every `up` with `restart: "no"`. It adopts v2.0.0-final databases at Alembic `20261125_0025`; older revisions must first be upgraded with v2.0.0-final. `restore-preparer` is a separate long-running migrator container that polls the staged-package queue and prepares uploads without Docker-socket access. The API, Worker, Webhook, and preparer depend on `migrate` completing successfully. The bind-mounted data directory must exist (`create_host_path: false`). For offline restore, first stop all database users, including the preparer: `docker compose stop api worker webhook restore-preparer`; then run `docker compose run --rm migrate restore <package> --maintenance-confirmed`.
