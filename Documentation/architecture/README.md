# Architecture

These pages explain how the running system is divided and how information moves between components.

| Question | Page |
|---|---|
| Which processes run, and what can each process access? | [Active Architecture](ARCHITECTURE.md) |
| Where do application use cases and infrastructure providers belong? | [Services and Call Boundaries](SERVICES.md) |
| How do scheduled and manual data paths work? | [Data Flows](DATA_FLOWS.md), [Trigger and Action Flows](TRIGGER_ACTION_FLOWS.md) |
| How is the browser client structured? | [Frontend Architecture](FRONTEND.md) |
| How are language-model inputs bounded and protected? | [LLM Pipeline](LLM_PIPELINE.md) |

The Fiber Gateway is the only process that queries the ArcGIS fiber SQL Server. The API, Worker, Webhook, and Migrator share the SQLite application database.
