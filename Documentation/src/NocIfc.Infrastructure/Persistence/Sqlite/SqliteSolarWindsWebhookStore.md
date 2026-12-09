# `NocIfc.Infrastructure/Persistence/Sqlite/SqliteSolarWindsWebhookStore.cs`

**Source:** [`src/NocIfc.Infrastructure/Persistence/Sqlite/SqliteSolarWindsWebhookStore.cs`](../../../../../src/NocIfc.Infrastructure/Persistence/Sqlite/SqliteSolarWindsWebhookStore.cs)

## Transactional persistence

Implements `ISolarWindsWebhookStore.PersistAsync` for normalized [`SolarWindsWebhookEvent`](../../../NocIfc.Domain/AIOps/SolarWindsWebhookEvent.md) values. One transaction couples alert insert/update with the corresponding `timeline_events` row.

- New alerts insert event type/severity/node/IP/status/details/raw JSON/mapped site/receive time/device type; dispatch/ticket/correlation/needs-dispatch start false and category starts `General Degradation`. The same transaction upserts `alert_trigger_daily` for the UTC day, node, and site, adding one to `trigger_count`. Resolution events never count.
- Resolution events update every unresolved row with the same node and, when a known site is supplied, the same mapped site. Empty or `Unknown` site acts as an unknown-site fallback and matches that node across sites. The store then emits a site-scoped timeline resolution entry.

The raw webhook payload is stored as supplied by the normalizer/processor for alert inspection and is subject to database backup/retention policy. The HTTP host has already applied HMAC, body-size, and JSON-shape checks; this store does not repeat those validations or perform external sends. See [`SolarWindsWebhookCommands`](../../../NocIfc.Application/Features/AIOps/SolarWindsWebhookCommands.md) and [Webhook guide](../../../../WEBHOOK.md).
