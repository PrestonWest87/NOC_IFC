# `NocIfc.Webhook/Program.cs`

**Source:** [`src/NocIfc.Webhook/Program.cs`](../../../src/NocIfc.Webhook/Program.cs)

## Runtime role and composition

This file is the standalone SolarWinds webhook host. It requires `DATABASE_URL`, constructs validated [`WebhookSecurityOptions`](WebhookSecurityOptions.md), registers SQLite readiness and restore coordination, a bounded in-memory queue, signature verification, the persistence command, and background processor/status services. It does not expose the main API's authentication middleware; webhook request admission is governed by HMAC configuration and validation.

## HTTP surface

### `GET /health`

Returns `{ "status": "ok" }` for process liveness. It does not imply database readiness; request admission checks the separately maintained `WebhookReadinessState`.

### `POST /webhook/solarwinds`

The handler rejects requests while restore maintenance is active or the SQLite readiness probe is false (503). It applies the configured request-body size limit at the server feature where possible, checks declared `Content-Length`, and independently reads the stream with a hard byte bound. It verifies the configured signature/timestamp before parsing JSON, then requires a non-empty JSON object with at most 100 top-level properties.

Validated raw bytes are enqueued, not synchronously persisted. Queue-full or a restore race returns 503; successful enqueue returns HTTP 200 with `status: accepted`. Invalid JSON returns 400, invalid shape returns 422, excessive body size returns 413, and `WebhookRejectionException` preserves the verifier's 401/409/503 status. Unexpected pre-enqueue failures are logged and mapped to a generic 500 response; client cancellation is rethrown.

## Body bounds and responsibility split

`ReadBodyAsync` reads in 16 KiB chunks into a buffer initially capped at 64 KiB, and throws as soon as the configured maximum would be exceeded. The request thread only validates and queues; [`SolarWindsWebhookProcessor`](SolarWindsWebhookProcessor.md) performs normalization and database writes in a scoped background operation. Because the queue is process-local, an accepted body may be lost if the process exits before processing.

The file also contains the empty `WebhookBodyTooLargeException` signal and `partial Program` declaration used by host tests; neither changes the public response contract.

## Related code

- [`WebhookSignatureVerifier`](WebhookSignatureVerifier.md) defines exact HMAC and replay checks.
- [`SolarWindsWebhookQueue`](SolarWindsWebhookQueue.md) bounds accepted in-memory work and tracks restore-visible pending messages.
- [`SolarWindsWebhookProcessor`](SolarWindsWebhookProcessor.md) consumes queued payloads and publishes process status.
- [Webhook operations](../../operations/WEBHOOK.md) documents the sender contract, configuration, readiness, and troubleshooting.
