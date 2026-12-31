# C# Application Services and Call Boundaries

## Dependency direction

The active runtime uses a modular monolith, not the former Python `src/services.py` service layer:

```text
NocIfc.Api / NocIfc.Worker / NocIfc.Webhook
                    ↓
             NocIfc.Application
                    ↓
               NocIfc.Domain

NocIfc.Infrastructure implements application persistence/provider ports.
```

Hosts bind HTTP, Worker jobs, and Webhook input to application use cases. Application features own validation/orchestration and call narrow abstractions. Infrastructure owns SQLite SQL and external HTTP/SMTP/LLM behavior. Domain records carry inputs/results without transport dependencies.

## Feature entry points

| Feature | Application source | Main ports/side effects |
|---|---|---|
| Identity and recovery | `Features/Identity/` | Session/authentication stores, password verifier/hasher, role/user directories, reviewer email |
| Settings and administration | `Features/Settings/` | Validated settings/reference imports, scheduler revisions, asset/site writes, database maintenance |
| Threat ingestion | `Features/Threat/` | RSS/CISA/cloud/crime providers, SQLite article/CISA KEV/outage stores, optional LLM BLUF |
| Regional data | `Features/Regional/` | NWS/GeoJSON/WFCA/telemetry providers, cache/filter/coverage logic, email alerts |
| AIOps/RCA | `Features/AIOps/` | Alert/site-scoped queries, RCA analysis, ticket/page delivery, webhook normalization |
| Dashboards and briefs | `Features/Dashboard/` | Executive/Internal scoring and provider-aware brief generation/persistence |
| Reporting | `Features/Reporting/` | Daily Fusion/custom report generation, saved reports, broadcast preparation |
| Email | `Features/Email/` | Active-profile sender operations and brief/report broadcast |
| Operational Email | `Features/OperationalEmail/` | Catalog/composition, company routing, immutable snapshots, schedules, queue, and delivery history |
| Fiber Incidents | `Features/FiberIncidents/` | Incident/crew/route commands, active-board metrics, company-scoped update drafts, closure brief, and artifact preparation |
| Resource Management | `Features/Resources/` | Equipment/personnel validation and status-location rules; `IResourceStore` writes with same-transaction audit events |

Cross-cutting model work uses offline model-aware token counting and planning, deterministic intelligence preprocessing, typed untrusted-evidence delimiters, and the provider-neutral chat port. The API and Worker register the same SQLite-backed completion cache around `ProviderAwareLlmClient`; see [LLM Pipeline](LLM_PIPELINE.md) for the execution and failure boundaries.

## Host composition roots

- `src/NocIfc.Api/Program.cs` registers request-facing feature use cases, middleware, controllers, WebSocket hub, and shared SQLite/provider adapters.
- `src/NocIfc.Worker/Program.cs` registers the scheduler, background job handlers, integration clients, and queue processors.
- `src/NocIfc.FiberGateway/FiberGatewayApp.cs` maps the token-protected fiber endpoints onto the SQL Server provider, metadata client, and topology diagnostics. The API registers `FiberGatewayClient` for `IFiberNetworkProvider`, `ISqlServerReadOnlyMetadataClient`, and `ISqlServerFiberTopologyDiagnosticClient`.
- `src/NocIfc.Webhook/Program.cs` registers signature verification, the bounded webhook queue, persistence, readiness, and restore status.

Each source page under `Documentation/src/` describes its file-level public surface, validation, side effects, errors, persistence/provider interactions, and related tests. The main route/job contracts are in [API](../reference/API.md), [Scheduler](../reference/SCHEDULER.md), and [Webhook](../operations/WEBHOOK.md).

## Database preparation

`NocIfc.Migrator` provides the database tools.

- The one-shot `migrate` mode applies EF Core migrations ([`DatabaseMigrator`](../src/NocIfc.Infrastructure/Persistence/EntityFramework/DatabaseMigrator.md)), seeds defaults ([`DatabaseSeeder`](../src/NocIfc.Infrastructure/Persistence/EntityFramework/DatabaseSeeder.md)), and must finish before the API, Worker, or Webhook starts.
- The long-running `restore-worker` mode backs the Compose `restore-preparer` service. It watches `backups/staged` for package changes and checks again every five minutes. When a package appears or is removed, it prepares a migrated database. It does not access the Docker socket.
- The image also provides the offline restore command.

The repository does not contain Python code.
