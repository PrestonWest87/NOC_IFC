# `NocIfc.Infrastructure/Integrations/Threat/CloudStatusSyncClient.cs`

**Source:** [`src/NocIfc.Infrastructure/Integrations/Threat/CloudStatusSyncClient.cs`](../../../../../src/NocIfc.Infrastructure/Integrations/Threat/CloudStatusSyncClient.cs)

## Provider synchronization

The client polls a fixed feed catalog for AWS, Google Cloud, Azure, Microsoft's Admin Center RSS feed (`https://status.cloud.microsoft/api/feed/mac`), and configured SaaS providers. It also polls SAP when `sap_status_feed_url` is set. SAP has no public feed; the client reads the effective URL from `IOperationalIntegrationSettingsStore` on every sync.

Up to five feeds run concurrently. Each request uses a NOC IFC User-Agent, accepts RSS/Atom/XML, and reads at most 4 MiB. A provider failure is reported without stopping successful feeds from being parsed.

The client parses feeds with `XmlReader`. It prohibits DTDs and external resolution and caps document characters. It handles RSS `item` and Atom `entry` formats, including links, summary/description/content, timestamps, status, and ID/GUID.

AWS `PST`/`PDT` RFC-style publish dates are converted to numeric UTC offsets. The client skips malformed or missing source dates and reports a provider failure. It does not replace them with poll time, which would make an old RSS item appear new on every sync.

The client considers entries updated in the previous seven days and keeps at most 15 per provider. Every provider, including Microsoft 365 and configured SAP, must identify a U.S. region/location in its title, description, ID, or link. It filters non-U.S., global-only, and unscoped entries.

[`CloudStatusRegionScope`](CloudStatusRegionScope.md) recognizes AWS/GCP `us-*` regions, Azure U.S. region codes, named U.S. regions, and explicit United States/USA locations. “North America” alone does not count as U.S. evidence.

The client keeps other providers' maintenance notices and marks them with [`CloudMaintenanceNotice`](../../../NocIfc.Application/Features/Threat/CloudMaintenanceNotice.md) and their time window. A notice older than seven days remains if its window has not ended. A notice with an ended window is stored as resolved.

Filtering and status detection use raw feed text. The stored description is then cleaned to plain text with [`FeedText`](../../../NocIfc.Application/Features/Threat/FeedText.md). Microsoft 365 uses its own line-preserving cleanup.

## Status and reconciliation

Provider-specific status parsing recognizes resolved keywords. Microsoft 365 uses explicit active/resolved status-code sets. In the Admin Center RSS feed, `Available` means resolved.

AWS and Microsoft 365 source IDs are stored, up to 255 characters. This lets updates to an existing feed item update its row rather than create another. An AWS RSS GUID identifies a feed item/update, not a canonical incident thread.

The adapter extracts service names and U.S.-region hints. It limits status codes to 64 characters.

`SqliteCloudStatusSyncStore.ReconcileAsync` performs idempotent upsert/resolution. On each sync, it removes rows outside the U.S. scope and cleans exact duplicate rows. The result reports added/resolved/filtered counts, out-of-scope and duplicate removals, and failed providers.

For Microsoft 365, fetch/parse failures yield a safe freshness error while preserving the previous last-good status data. Other provider feed failures are likewise represented in the outcome; they are not treated as an empty successful feed. Network exceptions are isolated per feed, but cancellation of the overall sync propagates.

## Important implementation detail

The feed URL catalog and service/status heuristics are code constants; adding a provider or changing its status vocabulary requires updating this adapter and its fixture-based integration tests. See [Cloud Services data flow](../../../../architecture/DATA_FLOWS.md) and [`CloudStatusSyncCommands`](../../../NocIfc.Application/Features/Threat/CloudStatusSyncCommands.md).
