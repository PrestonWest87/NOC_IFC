# `NocIfc.Webhook/WebhookSecurityOptions.cs`

**Source:** [`src/NocIfc.Webhook/WebhookSecurityOptions.cs`](../../../src/NocIfc.Webhook/WebhookSecurityOptions.cs)

## Configuration snapshot

The immutable record captures webhook security configuration at host startup:

| Setting | Default | Accepted values |
|---|---|---|
| `WEBHOOK_HMAC_SECRET` | Empty | UTF-8 secret; empty means signed traffic cannot be accepted unless unsigned mode is explicitly enabled. |
| `WEBHOOK_SIGNATURE_HEADER` | `X-SolarWinds-Signature` | Header name. |
| `WEBHOOK_TIMESTAMP_HEADER` | `X-SolarWinds-Timestamp` | Header name. |
| `WEBHOOK_REPLAY_WINDOW_SECONDS` | 300 | Integer 0–86,400. |
| `WEBHOOK_MAX_BODY_BYTES` | 1,048,576 | Integer 1–16,777,216. |
| `ALLOW_UNSIGNED_WEBHOOKS` | `false` | Boolean text only. |

`FromConfiguration` snapshots the values once while the webhook host is composing services; changing environment configuration requires a process restart. Integer parsing uses invariant digits and rejects signs/whitespace outside `NumberStyles.None`; booleans must parse as `true` or `false`. Invalid settings throw during startup rather than silently broadening limits or disabling signature checks.

## Security interaction

An empty HMAC secret does not itself permit anonymous webhook traffic. `WebhookSignatureVerifier` rejects requests with 503 unless `AllowUnsigned` is true. When a positive replay window is configured (the default), a signed request must carry the timestamp header.

## Related code

- [`WebhookSignatureVerifier`](WebhookSignatureVerifier.md) applies the signature and timestamp policy.
- [`Program`](Program.md) enforces `MaxBodyBytes` at both server and stream-reading boundaries.
