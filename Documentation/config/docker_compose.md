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

## Resource limits

Each service sets `deploy.resources.limits` (CPU and memory) and `memswap_limit` equal to its memory limit, so containers do not swap.

| Service | Memory | CPUs | Measured process memory | Heaviest work |
|---|---|---|---|---|
| `api` | 384 MiB | 2.0 | ≤ 110 MiB | Manual and pre-restore backups, retention cleanup run from Settings, restore install, uploads |
| `worker` | 256 MiB | 1.5 | ~75 MiB | Startup jobs (RSS, KEV catalog, hazards), weekly backup, hourly retention cleanup |
| `webhook` | 128 MiB | 0.5 | ~40 MiB | SolarWinds alert ingestion |
| `migrate` | 256 MiB | 1.0 | ~45 MiB | Migrations and the one-time incremental-vacuum `VACUUM` |
| `restore-preparer` | 256 MiB | 1.0 | ~40 MiB | Decrypting, extracting, and migrating a staged backup |
| `web` | 64 MiB | 0.5 | ~12 MiB | nginx static files and proxying |

The figures come from running each operation against 0.3 GB and 1.6 GB databases. Process (anonymous) memory did not grow with database size; the backup and restore code streams in 1 MiB chunks and SQLite uses a small fixed cache. What grows is the page cache, which counts toward a container's memory but is reclaimed at the limit; under these limits the 1.6 GB runs finished as fast as without them, with no out-of-memory kills. A 5 GB database therefore needs the same memory, only more time: the single-threaded `VACUUM`, backup compression, and restore preparation each use about one core.

.NET reads the cgroup limit and caps its GC heap at 75% of it. Raise a limit if `docker compose ps` shows a container restarting or `docker inspect -f '{{.State.OOMKilled}}' <container>` reports `true`. The Vite `web-dev` profile is development-only and has no limits.
