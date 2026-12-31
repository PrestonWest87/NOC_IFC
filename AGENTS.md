# NOC Intelligence Fusion Center — Agent Instructions

The IFC is a NOC operations workspace for threat intelligence, infrastructure alerts, regional hazards, incidents, and operational reporting.

## Agent Operating Rules

- **Communication:** Respond in ISO 24495-1:2023 plain language. Keep full technical precision; cut filler, pleasantries, and summaries of what you are about to do.
- **Proof before edits:** When auditing bugs or state, prove the failure path (including retries, race conditions, or out-of-order async calls) before modifying code.
- **Deterministic first:** Never rely on prose rules if a type, linter, or test can enforce the constraint. If you fix a bug, encode the invariant as a test or type.
- **No slop stacking:** If a file requires more than two corrective patches in one task, stop patching, summarize what you learned, and rewrite the module cleanly.

## Branch and change safety

- The working branch `dev` runs the .NET 10/C# API, Worker, Webhook, Migrator, Fiber Gateway, and React/Vite client.
- Keep `main`'s production Compose and `./data` storage separate from `dev`'s Compose and `./data-dev`. The `architecture/monolith-to-decoupled` branch retains the FastAPI runtime. Keep `dev-c` isolated.
- Check `git status --short --branch` before editing. Preserve existing changes and untracked files; stage only files needed for the request.
- Keep work on the checked-out branch. Do not merge, synchronize, commit, or push branches unless the user asks.
- Do not access or change production systems. Production-only checks must be run by an authorized operator. Never infer production data from local databases.

## Runtime and data safety

- On `dev`, `compose.yaml` includes `compose.dev-c.yaml`. Defaults are project `noc-ifc-dev`, storage `./data-dev`, and host ports 8102 (API), 8099 (Webhook), 8503 (web), and 5174 (Vite HMR). `.env` may override the project, data path, and `NOC_*_PORT` values; `.env.example` is the environment reference.
- The one-shot Compose `migrate` service runs before the other hosts and owns migration and default seeding. EF Core migrations are the schema authority. The migrator can adopt an Alembic database at revision `20261125_0025`.
- Never edit or regenerate the hand-checked baseline migration or `alembic_20261125_0025.schema`. Use forward migrations.
- Before database migration, restore, release, or destructive administrative work, create and verify a backup. Test schema changes against disposable database copies and the relevant fresh, upgrade, adoption, or restore path.
- Keep `.env`, keys, production data, and plaintext database exports out of version control.

## Architecture and access control

- Keep backend dependencies flowing Domain → Application → Infrastructure. API, Worker, Webhook, and Migrator are host/composition roots; keep controllers thin and put use cases in `src/NocIfc.Application/Features/`.
- The Fiber Gateway is the only process that queries the ArcGIS fiber SQL Server. The API calls it through `FiberGatewayClient`.
- Enforce authorization on the server for protected HTTP routes, WebSocket commands, and user-scoped data. The frontend is not an authorization boundary.
- Use stable IDs from `contracts/permission_catalog.json`; `system.admin` is a permission, not a role name. Users may hold multiple roles. Changing a permission ID requires a data migration; `RbacLegacyPermissionMap` is frozen. Do not seed Fiber permissions to analyst or custom roles by default.
- Bootstrap must preserve operator-edited keyword weights. The local article classifier and Keep/Dismiss feature are retired; historical feedback is inert.
- `/regional/compile-map` has a six-position response consumed by the frontend. Update the producer and consumer together when changing that contract.

## Tests and documentation

- Tracked C# tests are under `qa/`. Run `dotnet test NocIfc.sln` for relevant backend changes.
- Run `npm run build` from `web/` for frontend changes.
- Tests under `tests/` are local-only. Do not stage or re-add them unless the user asks.
- For database or deployment changes, run the applicable migration, Compose, health, and readiness checks. Run `git diff --check` before completing work, and report checks that could not be run.
- Update the relevant canonical documentation under `Documentation/` when behavior, API, schema, permissions, scheduling, deployment, or operations change.

## Open work and settled decisions

- **RBAC:** The `dev-perms` work is integrated into `dev`. An operator-run production cutover rehearsal remains open; see `Documentation/operations/MAINTENANCE.md#role-based-access-cutover-rehearsal`. The `dev-db-opt` merge also remains open; review its migration and Administration Retention permission before any merge.
- **Operational Email issue #3:** Keep all 11 templates; Fiber Maintenance stays separate from Maintenance Notice; Fiber Outage ONPAGE is a one-shot page outside the outage thread; recipients stay uncapped. Gmail sending is removed. Keep `NocOnpageEmail`, `ItnetworkOnpageEmail`, and the `SmtpRecipient` fallback.
- **Operational Email phase 6 is blocked:** It needs an authorized, read-only production check of `operational_emails.fields_json` before migrating legacy fields. Local databases have no linked history; do not infer production data from them.
- Linked follow-up fields are template-owned. Keep the two source-list endpoints separate; they already share a store query. Extract the composer follow-up hook only if there is a clear need and browser verification.

## Useful commands and references

```bash
docker compose --profile dev up --build -d
dotnet test NocIfc.sln
cd web && npm run build
```

- Start with `Documentation/README.md` for current C# documentation and `Documentation/engineering/CODE_REFERENCE.md` for source ownership.
- See `Documentation/operations/MAINTENANCE.md`, `Documentation/reference/MIGRATION_COMPATIBILITY.md`, and `Documentation/administration/PERMISSIONS.md` for release/data safety, migrations, and access rules.
- See `README_DEV_C.md` for the C# conversion record. Use `.env.example` as the environment-variable source.
