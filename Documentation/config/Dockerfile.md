# C# Backend Dockerfile

**Path:** `deploy/Dockerfile.backend`

The multi-stage .NET 10 build publishes five separate runtime targets from the shared solution:

| Target | Entry point | Host |
|---|---|---|
| `api` | `NocIfc.Api.dll` | REST/WebSocket API, port 8101 |
| `worker` | `NocIfc.Worker.dll` | Scheduled jobs |
| `webhook` | `NocIfc.Webhook.dll` | SolarWinds gateway, port 8100 |
| `fiber-gateway` | `NocIfc.FiberGateway.dll` | ArcGIS fiber SQL Server access for the API, loopback port 8103 |
| `migrator` | `NocIfc.Migrator.dll` | One-shot EF migration/seeding and offline restore (`migrate` service), or long-running queued restore preparation (`restore-preparer` service) |

The `restore` stage restores `NocIfc.sln` for the build's Linux runtime (`linux-x64` or `linux-arm64`, from `TARGETARCH`), and the `build` stage publishes each target framework-dependent for that runtime, so images carry only that platform's native SQLite library. The runtime targets do not run tests; agents and developers run `dotnet test` on the host. To run both suites in a container, build the `test` target: `docker build -f deploy/Dockerfile.backend --target test .`. Runtime images use `mcr.microsoft.com/dotnet/aspnet:10.0`; no Python runtime or Python package set is copied into them. The React/Nginx frontend remains a separate build in `web/Dockerfile`.

The build context includes `contracts/permission_catalog.json` and `contracts/column_defaults.json`, which are embedded into the Application and Infrastructure assemblies.
