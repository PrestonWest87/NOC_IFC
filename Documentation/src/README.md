# C# Backend Source Reference

This tree mirrors the backend source under `src/NocIfc.*`: each hand-written `.cs` file has a page at the same path that links to the executable source. Project responsibilities, coverage rules, and the writing standard are in [Code Reference](../engineering/CODE_REFERENCE.md).

| Project | Start with |
|---|---|
| `NocIfc.Domain` | [`Domain/`](NocIfc.Domain/) |
| `NocIfc.Application` | [`Features/`](NocIfc.Application/Features/), [`Abstractions/`](NocIfc.Application/Abstractions/) |
| `NocIfc.Infrastructure` | [`Persistence/Sqlite/`](NocIfc.Infrastructure/Persistence/Sqlite/), [`Persistence/EntityFramework/`](NocIfc.Infrastructure/Persistence/EntityFramework/), [`Integrations/`](NocIfc.Infrastructure/Integrations/) |
| `NocIfc.Api` | [`Program`](NocIfc.Api/Program.md), [`Controllers/`](NocIfc.Api/Controllers/), [`Services/`](NocIfc.Api/Services/) |
| `NocIfc.Worker` | [`Program`](NocIfc.Worker/Program.md), [`SchedulerWorker`](NocIfc.Worker/SchedulerWorker.md), [`ScheduledJobExecutor`](NocIfc.Worker/ScheduledJobExecutor.md) |
| `NocIfc.Webhook` | [`Program`](NocIfc.Webhook/Program.md) |
| `NocIfc.FiberGateway` | [`FiberGatewayApp`](NocIfc.FiberGateway/FiberGatewayApp.md), [`SqlServer/`](NocIfc.FiberGateway/SqlServer/) |
| `NocIfc.Migrator` | [`Program`](NocIfc.Migrator/Program.md) |

EF Core owns the schema. [`NocIfc.Migrator`](NocIfc.Migrator/Program.md) applies migrations, seeds defaults, and adopts databases created by the retired Alembic tooling at `20261125_0025`. Scaffolded entity classes and generated migrations are documented per folder ([`Entities/`](NocIfc.Infrastructure/Persistence/EntityFramework/Entities/README.md), [`Migrations/`](NocIfc.Infrastructure/Persistence/EntityFramework/Migrations/README.md)).

Cross-cutting token counting, batching, preprocessing, untrusted-data boundaries, and completion-cache behavior are described in the [LLM Pipeline guide](../architecture/LLM_PIPELINE.md).
