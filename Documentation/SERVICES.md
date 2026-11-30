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
| Threat ingestion | `Features/Threat/` | RSS/CISA/cloud/crime providers, SQLite article/IOC/outage stores, optional LLM BLUF |
| Regional data | `Features/Regional/` | NWS/GeoJSON/WFCA/telemetry providers, cache/filter/coverage logic, email alerts |
| AIOps/RCA | `Features/AIOps/` | Alert/site-scoped queries, RCA analysis, ticket/page delivery, webhook normalization |
| Dashboards and briefs | `Features/Dashboard/` | Executive/Internal scoring and provider-aware brief generation/persistence |
| Reporting | `Features/Reporting/` | Daily Fusion/custom report generation, saved reports, broadcast preparation |
| Email | `Features/Email/` | Active-profile sender operations and brief/report broadcast |
| Operational Email | `Features/OperationalEmail/` | Catalog/composition, company routing, immutable snapshots, schedules, queue, and delivery history |

## Host composition roots

- `src/NocIfc.Api/Program.cs` registers request-facing feature use cases, middleware, controllers, WebSocket hub, and shared SQLite/provider adapters.
- `src/NocIfc.Worker/Program.cs` registers the scheduler, background job handlers, integration clients, and queue processors.
- `src/NocIfc.Webhook/Program.cs` registers signature verification, the bounded webhook queue, persistence, readiness, and restore status.

Each source page under `Documentation/src/` describes its file-level public surface, validation, side effects, errors, persistence/provider interactions, and related tests. The main route/job contracts are in [API](API.md), [Scheduler](SCHEDULER.md), and [Webhook](WEBHOOK.md).

## Retained host-side Python

Python is not part of an application image. Retained host modules under `src/core/` and `src/models/` have concise source-linked references under [`src/host-python/`](src/host-python/); their Alembic migration/bootstrap, encrypted-backup, and saved-route-contract workflows are documented in [Getting Started](GETTING_STARTED.md), [Migration Compatibility](MIGRATION_COMPATIBILITY.md), and [Maintenance](MAINTENANCE.md). Removed Python API/service/worker source is not described as active code.
