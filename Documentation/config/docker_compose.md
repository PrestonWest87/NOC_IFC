# C# Compose Topology

The tracked `compose.yaml` includes `compose.dev-c.yaml` (a retained filename), and both files are identical on `main` and `dev`. Their defaults are main's production layout, compatible with v2.0.0-final: project `noc_ifc`, the existing `./data` directory, and API/webhook/web/Vite on host ports 8101/8100/8501/5173. Each checkout's untracked `.env` can override them, so a pull request between the branches never changes the deployment layout. A development checkout keeps its stack isolated with:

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

The settings belong to the checkout directory, not the branch: switching branches in a development checkout keeps its `.env`, so it keeps using `./data-dev`. See [`.env.example`](env_example.md#compose-settings).

| Service | Build target | Host port (default) | Storage |
|---|---|---:|---|
| `migrate` (one-shot) | `deploy/Dockerfile.backend:migrator` | Internal | `${NOC_DATA_DIR}:/app/data` |
| `restore-preparer` (queue worker) | `deploy/Dockerfile.backend:migrator` (`restore-worker`) | Internal | `${NOC_DATA_DIR}:/app/data` |
| `api` | `deploy/Dockerfile.backend:api` | `NOC_API_PORT` (8101; container 8101) | `${NOC_DATA_DIR}:/app/data` |
| `worker` | `deploy/Dockerfile.backend:worker` | Internal | `${NOC_DATA_DIR}:/app/data` |
| `webhook` | `deploy/Dockerfile.backend:webhook` | `NOC_WEBHOOK_PORT` (8100; container 8100) | `${NOC_DATA_DIR}:/app/data` |
| `web` | `web/Dockerfile` | `NOC_WEB_PORT` (8501; container 5173) | None |
| `web-dev` (`dev` profile) | `node:22-alpine` | `NOC_VITE_PORT` (5173; container 5173) | `./web` and named node_modules volume |

All services use Docker's built-in `bridge` network. Nginx and Vite reach the API through the `noc-ifc-api` host-gateway alias on the API's host port: Compose passes `NOC_API_PORT` to the `web` container, whose Nginx template fills it in at startup, and sets `VITE_API_URL` for `web-dev`. Backend services read `.env`; the API's `CORS_ORIGINS` and `PUBLIC_APP_URL` default to the port-8501 values when `.env` leaves them unset.

Backend images run as UID/GID `10001:10001`; the bound data directory and existing SQLite/WAL files must be writable by that identity. `TMPDIR` and `ASPNETCORE_TEMP` point at `/app/data` so large temporary files use the data mount instead of the container's small writable layer. Backup staging writes its scratch files under `/app/data/backups/staged` either way.

```bash
docker compose config
docker compose up --build -d
docker compose --profile dev up --build -d
```

`migrate` runs on every `up` with `restart: "no"`. It adopts v2.0.0-final databases at Alembic `20261125_0025`; older revisions must first be upgraded with v2.0.0-final. `restore-preparer` is a separate long-running migrator container that polls the staged-package queue and prepares uploads without Docker-socket access. The API, Worker, Webhook, and preparer depend on `migrate` completing successfully. The bind-mounted data directory must exist (`create_host_path: false`). For offline restore, first stop all database users, including the preparer: `docker compose stop api worker webhook restore-preparer`; then run `docker compose run --rm migrate restore <package> --maintenance-confirmed`.
