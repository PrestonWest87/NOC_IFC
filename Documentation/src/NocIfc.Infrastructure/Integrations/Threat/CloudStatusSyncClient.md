# `NocIfc.Infrastructure/Integrations/Threat/CloudStatusSyncClient.cs`

**Source:** [`src/NocIfc.Infrastructure/Integrations/Threat/CloudStatusSyncClient.cs`](../../../../../src/NocIfc.Infrastructure/Integrations/Threat/CloudStatusSyncClient.cs)

## Provider synchronization

The client polls a fixed feed catalog for AWS, Google Cloud, Azure, Microsoft's Admin Center RSS feed (`https://status.cloud.microsoft/api/feed/mac`), and configured SaaS providers, plus provider `SAP` when `sap_status_feed_url` is set (SAP has no public feed; the effective value is read from `IOperationalIntegrationSettingsStore` on every sync). Up to five feeds run concurrently. Each request uses a NOC IFC User-Agent, accepts RSS/Atom/XML, and reads at most 4 MiB. A provider failure is isolated and reported rather than preventing parsing of successful feeds.

Feeds are parsed with `XmlReader` configured to prohibit DTDs and external resolution and to cap document characters. The adapter handles RSS `item` and Atom `entry` shapes, links, summary/description/content, timestamps, status, and ID/GUID. AWS `PST`/`PDT` RFC-style publish dates are normalized to their numeric UTC offsets; malformed or absent source dates are skipped and reported as a provider failure rather than replaced with poll time (which would make the same old RSS item look new on every sync). It considers entries updated in the previous seven days and at most 15 entries per provider. Clearly foreign-region events are filtered, except for the Microsoft 365 feed whose status is tracked separately. Other providers' maintenance notices are kept and flagged by [`CloudMaintenanceNotice`](../../../NocIfc.Application/Features/Threat/CloudMaintenanceNotice.md) with their window; a notice older than seven days is kept while its window has not ended, and one whose window has ended is stored resolved. The SAP tenant feed skips the foreign-region filter because it is already scoped to the tenant. Filtering and status detection read the raw feed text; the stored description is then cleaned to plain text with [`FeedText`](../../../NocIfc.Application/Features/Threat/FeedText.md) (Microsoft 365 keeps its own line-preserving cleanup).

## Status and reconciliation

Provider-specific status parsing recognizes resolved keywords; Microsoft 365 uses explicit active/resolved status-code sets, including `Available` as resolved for the Admin Center RSS feed. AWS and Microsoft 365 source IDs are stored (bounded to 255 characters) so edits to an existing feed item update its row rather than creating another. An AWS RSS GUID identifies an individual feed item/update, not a canonical incident thread. The adapter extracts service names and US-region hints and limits status codes to 64. `SqliteCloudStatusSyncStore.ReconcileAsync` performs idempotent upsert/resolution and stores Microsoft 365 last-attempt/last-good freshness. The returned outcome reports added/resolved counts, filtered count, and providers that failed.

For Microsoft 365, fetch/parse failures yield a safe freshness error while preserving the previous last-good status data. Other provider feed failures are likewise represented in the outcome; they are not treated as an empty successful feed. Network exceptions are isolated per feed, but cancellation of the overall sync propagates.

## Important implementation detail

The feed URL catalog and service/status heuristics are code constants; adding a provider or changing its status vocabulary requires updating this adapter and its fixture-based integration tests. See [Cloud Services data flow](../../../../DATA_FLOWS.md) and [`CloudStatusSyncCommands`](../../../NocIfc.Application/Features/Threat/CloudStatusSyncCommands.md).
