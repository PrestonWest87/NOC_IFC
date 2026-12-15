# `NocIfc.Infrastructure/Integrations/Elastic/ElasticSearchClient.cs`

**Source:** [`src/NocIfc.Infrastructure/Integrations/Elastic/ElasticSearchClient.cs`](../../../../../src/NocIfc.Infrastructure/Integrations/Elastic/ElasticSearchClient.cs)

## Contract and request construction

Implements `IElasticEventSource.SearchHighSeverityAsync(settings, sinceUtc, cancellationToken)`. It validates an absolute HTTP(S) endpoint with no embedded credentials/query/fragment, a result page size from 1–5,000, and a finite timeout in `(0,120]` seconds. It constructs a fresh `HttpClient` per sync, requests only the event fields used by the UI, searches across `*,-.*/_search`, filters by `@timestamp >= sinceUtc` and either severe text level or numeric severity `<= 3`, sorts newest first, and sends an optional Elasticsearch `ApiKey` header.

## Paging and bounds

Search results use scroll paging for at most 20 pages. Each response is streamed and capped at 32 MiB. Scroll state is cleared in `finally`, including after mapping failures; cleanup errors are intentionally swallowed so they do not replace the primary search result/error. No partial result is returned after an HTTP or JSON failure.

## TLS policy

Certificate verification is enabled by default. A configured PEM or certificate file is loaded as a custom root trust store, while hostname mismatch is still rejected. Disabling verification explicitly accepts all server certificates. Automatic redirects are disabled so API keys are not silently forwarded to another host. Loaded certificates and handlers are disposed after the call.

## Result mapping

Each hit needs `_id`; missing IDs are skipped. The result ID combines index and document ID. Text `log.level` is preferred for severity; otherwise numeric `event.severity` maps to CRITICAL/HIGH/WARNING thresholds. Message falls back from `message` to `event.original`, source IP from `source.ip` to `log.source.address`, and category arrays use their first entry. Timestamps parse as UTC and fall back to current UTC on invalid data. Message text is truncated to 250 characters.

## Related code

- [`ThreatHuntingCommands`](../../../NocIfc.Application/Features/Threat/ThreatHuntingCommands.md) controls manual/scheduled cache synchronization and bounds.
- [`SqliteThreatHuntingStore`](../../Persistence/Sqlite/SqliteThreatHuntingStore.md) persists mapped events.
- [Threat Hunting integration reference](../../../../OPERATIONS_REFERENCE.md) describes settings and operator behavior.
