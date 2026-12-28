# `NocIfc.Worker/Program.cs`

**Source:** [`src/NocIfc.Worker/Program.cs`](../../../src/NocIfc.Worker/Program.cs)

## Runtime role

This is the Worker composition root. It builds a generic host, requires `DATABASE_URL`, registers the SQLite adapter, application use cases, external HTTP clients, and one `SchedulerWorker`, then runs until host shutdown. There is no API or HTTP listener in this process.

## Dependency composition

- Singleton infrastructure includes the SQLite connection/readiness services, restore-maintenance control, integration-environment snapshot, backup settings/manager, Arkansas fire-coverage geometry, wildfire snapshot cache, NWS configuration, investigation state, and LLM endpoint policy.
- Database stores and application commands are scoped so each scheduled execution gets an isolated async DI scope through `SchedulerWorker`.
- `SqliteEmailSender` is exposed as both `IEmailSender` and `IOperationalEmailSender`; the worker's scheduled email and alert paths use the same persisted SMTP relay settings.
- Typed HTTP clients set explicit timeouts. LLM, wildfire, regional hazard, and telemetry handlers disable automatic redirects; the crime client uses [`CrimeDataCertificatePolicy`](../NocIfc.Infrastructure/Integrations/Threat/CrimeDataCertificatePolicy.md) as its primary handler; article-content fetching also has its own public-URL safety boundary.
- LLM chat uses `CachedLlmChatCompletionClient` over `ProviderAwareLlmClient` and the shared SQLite completion cache. Its file admission gate is shared with the API by database-directory path; cache contents are short-lived and cache errors do not stop inference.
- All 23 registry jobs must have a C# handler in `ScheduledJobExecutor`; the Worker fails startup when the settings registry and executor disagree.

## Configuration parsing

The host reads uppercase environment configuration using .NET's configuration provider. `DATABASE_URL` is mandatory. `ReadBoolean` rejects malformed booleans; `ReadDouble` requires a finite value greater than zero and at most 120; `ReadInteger` accepts 1 through 5,000. Missing values use the documented in-code fallback. The validated values configure Elastic, outbound recipients, the SAP status feed URL (`IntegrationEnvironmentSettings`), backup encryption, LLM endpoint policy, and provider clients before the scheduler starts.

## Lifecycle and failure behavior

`builder.Build().RunAsync()` owns cancellation and graceful host shutdown. Invalid required configuration throws during composition rather than starting a partially configured Worker. Database readiness and runtime job failures are handled by `SchedulerWorker`; this file does not run schema migrations. SQLite must already be at the latest EF migration (applied by [`NocIfc.Migrator`](../NocIfc.Migrator/Program.md)).

## Related code

- [`SchedulerWorker`](SchedulerWorker.md) handles database readiness, persisted settings reload, startup groups, non-overlap, and restore drain status.
- [`ScheduledJobExecutor`](ScheduledJobExecutor.md) maps registry keys to application use cases.
- [Scheduler operations](../../SCHEDULER.md) documents job timing and startup policy.
