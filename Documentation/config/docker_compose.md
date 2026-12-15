# C# Compose Topology

The tracked `compose.yaml` is the only application stack on `main`; it includes `compose.dev-c.yaml` (a retained filename whose main-branch configuration matches v2.0.0-final). The project is `noc_ifc`, uses the existing `./data` directory, and publishes API/webhook/web/Vite on 8101/8100/8501/5173. The separate `dev` branch keeps its isolated `noc-ifc-dev` project and `./data-dev` storage.

| Service | Build target | Host port | Storage |
|---|---|---:|---|
| `migrate` (one-shot) | `deploy/Dockerfile.backend:migrator` | Internal | `./data:/app/data` |
| `restore-preparer` (queue worker) | `deploy/Dockerfile.backend:migrator` (`restore-worker`) | Internal | `./data:/app/data` |
| `api` | `deploy/Dockerfile.backend:api` | 8101 (container 8101) | `./data:/app/data` |
| `worker` | `deploy/Dockerfile.backend:worker` | Internal | `./data:/app/data` |
| `webhook` | `deploy/Dockerfile.backend:webhook` | 8100 (container 8100) | `./data:/app/data` |
| `web` | `web/Dockerfile` | 8501 (container 5173) | None |
| `web-dev` (`dev` profile) | `node:22-alpine` | 5173 (container 5173) | `./web` and named node_modules volume |

All services use Docker's built-in `bridge` network. Nginx/Vite reach the API using the `noc-ifc-api` host-gateway alias. Backend services read `.env`; the web-dev service receives `VITE_API_URL` in Compose.

Backend images run as UID/GID `10001:10001`; the bound `data` directory and existing SQLite/WAL files must be writable by that identity. `TMPDIR` and `ASPNETCORE_TEMP` point at `/app/data` so large temporary files use the data mount instead of the container's small writable layer. Backup staging writes its scratch files under `/app/data/backups/staged` either way.

```bash
docker compose config
docker compose up --build -d
docker compose --profile dev up --build -d
```

`migrate` runs on every `up` with `restart: "no"`. It adopts v2.0.0-final databases at Alembic `20261125_0025`; older revisions must first be upgraded with v2.0.0-final. `restore-preparer` is a separate long-running migrator container that polls the staged-package queue and prepares uploads without Docker-socket access. The API, Worker, Webhook, and preparer depend on `migrate` completing successfully. The bind-mounted `./data` directory must exist (`create_host_path: false`). For offline restore, first stop all database users, including the preparer: `docker compose stop api worker webhook restore-preparer`; then run `docker compose run --rm migrate restore <package> --maintenance-confirmed`.
