# C# Backend Dockerfile

**Path:** `deploy/Dockerfile.backend`

The multi-stage .NET 10 build publishes three separate runtime targets from the shared solution:

| Target | Entry point | Host |
|---|---|---|
| `api` | `NocIfc.Api.dll` | REST/WebSocket API, port 8101 |
| `worker` | `NocIfc.Worker.dll` | Scheduled jobs |
| `webhook` | `NocIfc.Webhook.dll` | SolarWinds gateway, port 8100 |
| `migrator` | `NocIfc.Migrator.dll` | One-shot EF migration/seeding and offline restore (`migrate` service), or long-running queued restore preparation (`restore-preparer` service) |

The build restores `NocIfc.sln`, runs the application/API test projects, then publishes each target from the same build stage. Runtime images use `mcr.microsoft.com/dotnet/aspnet:10.0`; no Python runtime or Python package set is copied into them. The React/Nginx frontend remains a separate build in `web/Dockerfile`.

The build context includes `contracts/permission_catalog.json` and `contracts/column_defaults.json`, which are embedded into the Application and Infrastructure assemblies.
