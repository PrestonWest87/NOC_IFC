# `NocIfc.Webhook/WebhookSignatureVerifier.cs`

**Source:** [`src/NocIfc.Webhook/WebhookSignatureVerifier.cs`](../../../src/NocIfc.Webhook/WebhookSignatureVerifier.cs)

## Types

- `WebhookRejectionException` carries the HTTP status code and safe rejection message returned by the host.
- `WebhookSignatureVerifier` validates a signed request against the configured secret, header names, replay window, and supplied body bytes.

## Signature contract

When a secret is configured, the signature header is required. The verifier accepts a hex HMAC-SHA256 digest, optionally prefixed `sha256=`. If a timestamp is supplied, the signed content may be either the legacy raw body or UTF-8 `timestamp + "." + body`; the timestamped form is preferred and binds freshness to the digest. If no timestamp is supplied, raw-body signing is accepted only when the configured replay window is zero. With the normal positive window, missing timestamps are rejected.

Timestamps are parsed invariantly as Unix seconds, must be finite, and must fall within the absolute configured age window. Digest bytes are compared with `CryptographicOperations.FixedTimeEquals`. Missing/invalid signatures or timestamps return 401. If no HMAC secret is configured, requests fail closed with 503 unless `ALLOW_UNSIGNED_WEBHOOKS` explicitly permits unsigned traffic.

## Replay handling and process boundary

Timestamped successful signatures are recorded by signature alone in a lock-protected in-memory map (including the timestamp would let a legacy body-only signature replay with a fresh timestamp header). A repeated signature returns 409; identical bodies signed body-only within the window are therefore treated as replays. Entries older than the replay window are pruned on verification; the map is bounded to 10,000 entries by evicting oldest timestamps. Replay memory is process-local and is lost on restart; timestamps still bound the replay opportunity, but this does not provide a shared, durable nonce store across replicas.

## Related code

- [`WebhookSecurityOptions`](WebhookSecurityOptions.md) parses bounds and defaults.
- [`Program`](Program.md) invokes verification before JSON parsing and maps rejections to HTTP responses.
- [Webhook guide](../../operations/WEBHOOK.md) describes signing configuration for SolarWinds senders.
