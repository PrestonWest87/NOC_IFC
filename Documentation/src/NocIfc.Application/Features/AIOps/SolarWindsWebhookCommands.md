# `NocIfc.Application/Features/AIOps/SolarWindsWebhookCommands.cs`

**Source:** [`src/NocIfc.Application/Features/AIOps/SolarWindsWebhookCommands.cs`](../../../../../src/NocIfc.Application/Features/AIOps/SolarWindsWebhookCommands.cs)

## Normalization contract

`SolarWindsWebhookNormalizer.Normalize(JsonElement)` requires a JSON object and maps SolarWinds variants into `SolarWindsWebhookEvent`. Node name prefers `Node_Details.NodeName`, then `SysName`, then `entity_caption`; IP prefers nested `IP_Address`, then the first IPv4-like substring in raw JSON. Severity/alert level use top-level then custom-property fallbacks. Event name prefers `AlertName`, `check`, `class`, then description. Status prefers nested `StatusDescription`, then description.

Resolution is inferred only when status or description contains a whole-word resolution term (`resolved`, `up`, `ok`, `clear`, `operational`, `recovered`) and does not match the negated-resolution pattern (`not/never/no ...`). A positive match forces status to `Resolved`; negative text such as “not resolved” does not close an incident.

Device type first uses `AiopsRcaAnalysisEngine.NormalizeDomainHint` on the explicit node-type hint. Otherwise ordered keyword fingerprints classify Internet, Communications Equipment, Power Supplies, Compute, SCADA, then fallback `Network Node`. Site comes from custom Site/City or `Unknown`. Every normalized string is bounded by the record contract (node/event 512, IP 64, severity/alert/device 128, status 512, site 255, description 10,000).

`AddNormalizedAlertLevel` clones the original JSON and inserts `Normalized_Alert_Level`; it does not mutate the source element.

## Persistence command

`SolarWindsWebhookCommands.ExecuteAsync` parses queued bytes, requires a non-empty object, normalizes it, adds the normalized alert level to the raw stored copy, and calls `ISolarWindsWebhookStore.PersistAsync` with current UTC receive time. HMAC/body-size/queue/readiness checks are in the standalone webhook host; database/timeline writes are in `SqliteSolarWindsWebhookStore`. Parse/store errors propagate to the background processor for logging. See [Webhook flow](../../../../operations/WEBHOOK.md).
