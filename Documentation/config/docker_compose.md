# C# Compose Topology

The tracked `compose.yaml` is the only application stack on `dev`; it includes `compose.dev-c.yaml`. The C# dev project is isolated as `noc-ifc-dev` with `./data-dev`; the separate `dev-c` branch uses `noc-ifc-dev-c` and `./data-dev-c`. The Python runtime Compose file has been removed.

| Service | Build target | Host port | Storage |
|---|---|---:|---|
| `migrate` (one-shot) | `deploy/Dockerfile.backend:migrator` | Internal | `./data-dev:/app/data` |
| `restore-preparer` (queue worker) | `deploy/Dockerfile.backend:migrator` (`restore-worker`) | Internal | `./data-dev:/app/data` |
| `api` | `deploy/Dockerfile.backend:api` | 8102 (container 8101) | `./data-dev:/app/data` |
| `worker` | `deploy/Dockerfile.backend:worker` | Internal | `./data-dev:/app/data` |
| `webhook` | `deploy/Dockerfile.backend:webhook` | 8099 (container 8100) | `./data-dev:/app/data` |
| `web` | `web/Dockerfile` | 8503 (container 5173) | None |
| `web-dev` (`dev` profile) | `node:22-alpine` | 5174 (container 5173) | `./web` and named node_modules volume |

All services use Docker's built-in `bridge` network. Nginx/Vite reach the API using the host-gateway alias. Backend services read `.env`; the web services receive `VITE_API_URL` in Compose.

Backend images run as UID/GID `10001:10001`; the bound `data-dev` directory and existing SQLite/WAL files must be writable by that identity. `TMPDIR` and `ASPNETCORE_TEMP` point at `/app/data` so large temporary files use the data mount instead of the container's small writable layer. Because of that, `DOTNET_EnableDiagnostics: "0"` stops the runtime from leaving debugger pipes and diagnostics sockets in the data directory on every process start; set it to `1` temporarily to attach `dotnet-trace` or `dotnet-counters`. Backup staging writes its scratch files under `/app/data/backups/staged` either way.

```bash
docker compose config
docker compose up --build -d
docker compose --profile dev up --build -d
```

`migrate` runs on every `up` with `restart: "no"`. `restore-preparer` is a separate long-running migrator container that polls the staged-package queue and prepares uploads without Docker-socket access. The API, Worker, Webhook, and preparer depend on `migrate` completing successfully. The bind-mounted `./data-dev` directory must exist (`create_host_path: false`). For offline restore, first stop all database users, including the preparer: `docker compose stop api worker webhook restore-preparer`; then run `docker compose run --rm migrate restore <package> --maintenance-confirmed`.
