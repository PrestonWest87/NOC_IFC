# `.gitignore` — Repository Exclusion Rules

**Path:** `.gitignore`

Git uses this file to hide matching untracked paths from normal status/add operations. It does not untrack a path already committed, and entries here are separate from the Docker build exclusions in `.dockerignore`.

## Current patterns

| Pattern | Purpose |
|---|---|
| `.env` | Local environment/secrets file. `.env.example` is not ignored and is the checked-in template. |
| `.env.dev` | Optional local dev environment file; keep runtime credentials out of version control. |
| `docker-compose.yml` | Prevents a local legacy Python Compose file from being re-added; the tracked Python runtime Compose file has been removed. |
| `data/` | Main runtime SQLite database, encrypted backup packages, staged restores, and cached data. |
| `data-dev/` | Isolated `dev` SQLite database, encrypted backups, staged restores, and runtime cache data. |
| `data-dev-c/` | Data directory left from a retired branch (SQLite database, backups, runtime cache); still ignored so local copies are never committed. |
| `src/__pycache__/`, `__pycache__/`, `*.pyc`, `*.pyo` | Python bytecode and cache directories/files. |
| `.vscode/`, `.idea/` | Local editor/workspace configuration. |
| `debug_raw_payloads.json`, `export_payloads.py`, `noc_fusion_MASTER_BACKUP_2026-06-30_13-43.tar.gz` | Named local debug/export/archive artifacts. |
| `.DS_Store`, `Thumbs.db` | Operating-system metadata. |
| `web/node_modules/`, `web/dist/`, `*.tsbuildinfo` | Installed frontend dependencies, production build output, and TypeScript incremental-build state. |
| `**/tests/` | Automated tests are maintained locally and intentionally excluded from version control by repository policy. |

## Safe inspection

```bash
git check-ignore -v path/to/file
git status --short --ignored
```

`.env` contains secrets and must not be force-added. The checked-in `.env.example` is already outside the `.env` ignore pattern; review its contents for placeholders before use. Do not use `git add -f` to bypass a secret or test exclusion.
