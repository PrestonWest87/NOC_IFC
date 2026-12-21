# C# Compose Topology — `dev`

The dev checkout's `compose.yaml` includes `compose.dev-c.yaml` (a retained filename). It defaults to project `noc-ifc-dev`, host data directory `./data-dev`, and API/webhook/web/Vite host ports 8102/8099/8503/5174. The main production branch keeps its separate `noc_ifc` project, `./data` database, and `NOC_MAIN_*` settings.

This checkout reads `COMPOSE_PROJECT_NAME`, `NOC_DATA_DIR`, `NOC_API_PORT`, `NOC_WEBHOOK_PORT`, `NOC_WEB_PORT`, `NOC_VITE_PORT`, `NOC_CORS_ORIGINS`, and `NOC_PUBLIC_APP_URL` from `.env`. The backend bind mount uses `create_host_path: false`: `NOC_DATA_DIR` must resolve to an existing directory. Do not redirect this stack to main's `./data` or another database without an explicitly verified copy.

| Service | Build target | Host port (default) | Storage |
|---|---|---:|---|
| `migrate` (one-shot) | `deploy/Dockerfile.backend:migrator` | Internal | `./data-dev:/app/data` |
| `restore-preparer` (queue worker) | `deploy/Dockerfile.backend:migrator` (`restore-worker`) | Internal | `./data-dev:/app/data` |
| `api` | `deploy/Dockerfile.backend:api` | `8102` (container 8101) | `./data-dev:/app/data` |
| `worker` | `deploy/Dockerfile.backend:worker` | Internal | `./data-dev:/app/data` |
| `webhook` | `deploy/Dockerfile.backend:webhook` | `8099` (container 8100) | `./data-dev:/app/data` |
| `fiber-gateway` | `deploy/Dockerfile.backend:fiber-gateway` | None; API network namespace only | None |
| `web` | `web/Dockerfile` | `8503` (container 5173) | None |
| `web-dev` (`dev` profile) | `node:22-alpine` | `5174` (container 5173) | `./web` and named node_modules volume |

Services use Docker's built-in `bridge` network. Nginx and Vite reach the API through the `noc-ifc-api` host-gateway alias. Backend containers run as UID/GID `10001:10001`; ensure the existing `data-dev` directory and SQLite/WAL files are writable by that identity. `TMPDIR` and `ASPNETCORE_TEMP` point at `/app/data`; backup staging uses `/app/data/backups/staged`.

For a new disposable dev database only, create `data-dev` before startup. For an existing dev database, preserve its contents and confirm the configured directory before starting the migrator:

```bash
mkdir -p data-dev
docker compose up --build -d
docker compose --profile dev up --build -d
```

The `migrate` service runs on `up` and applies EF migrations/seeds; back up an existing database before upgrades. For offline restore, stop all database users including the preparer before running the migrator restore command.
