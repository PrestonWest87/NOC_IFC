# `NocIfc.Infrastructure/Integrations/Weather/TelemetrySyncClient.cs`

**Source:** [`src/NocIfc.Infrastructure/Integrations/Weather/TelemetrySyncClient.cs`](../../../../../src/NocIfc.Infrastructure/Integrations/Weather/TelemetrySyncClient.cs)

## Sync contract

Implements `ITelemetrySyncProvider.SyncAsync`. It reads and normalizes monitored ASNs from `system_config`, then runs ORNL power outages, RIPE BGP visibility, and IODA outage queries concurrently. Each upstream JSON response is streamed and capped at 8 MiB with a NOC IFC User-Agent.

## Provider-specific behavior

- **ORNL ODIN:** Reads Arkansas county outage records; only values over 100 customers are emitted. Coordinates use a fixed county map with a Little Rock-area fallback. A successful provider read replaces that provider's `regional_outages` rows in one SQLite transaction. Errors log a warning through the injected `ILogger` and retain prior rows.
- **RIPE BGP:** Queries each configured ASN with concurrency capped at five. A v4 visibility risk greater than `0.5` creates a `BGP Visibility Drop` anomaly only if that ASN has no unresolved anomaly. Existing resolved/current history is not deleted by this client. Errors in this branch propagate through `Task.WhenAll` to the scheduler.
- **IODA:** Queries Arkansas (`US-AR`) and each configured ASN over the previous 12 hours, at concurrency five. It keeps at most 1,000 alert rows per response and maps region/ASN events to approximate Arkansas/global locations with fixed display radii. Successful results replace IODA outage rows transactionally; a provider failure logs and retains existing IODA rows.

## ASN normalization and storage

`monitored_asns` is comma-separated. Optional `AS` prefixes are removed; only 1–10 ASCII digits survive, then values are normalized to `AS<number>` and deduplicated case-insensitively. ORNL/IODA replacement deletes only rows with the same provider name and inserts the new snapshot within one transaction, so the delete is rolled back if an insert fails. BGP anomaly creation uses a separate transaction.

The returned `TelemetrySyncResult` contains the three provider counts. [`TelemetrySyncCommands`](../../../NocIfc.Application/Features/Regional/TelemetrySyncCommands.md) handles job-level reporting; [regional data flows](../../../../DATA_FLOWS.md) describes where records appear.
