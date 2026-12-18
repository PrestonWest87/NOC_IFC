# SolarWinds Webhook — C# `main`

## Endpoint

The standalone ASP.NET Core host in `src/NocIfc.Webhook/` listens on container port 8100. It exposes `GET /health` and `POST /webhook/solarwinds`. Main Compose publishes host port 8100; the `dev` branch maps host port 8099. Network restriction belongs at the host firewall or trusted reverse proxy.

Successful submission returns HTTP 200 with `status="accepted"` after an in-memory queue write. It does **not** mean the SQLite transaction has committed.

## Request validation

The handler checks restore maintenance and database readiness, limits request bytes using `WEBHOOK_MAX_BODY_BYTES` (default 1 MiB, configurable 1 byte–16 MiB), parses a non-empty JSON object, and accepts at most 100 top-level properties. Invalid JSON returns 400, invalid object/field count returns 422, oversized input returns 413, and maintenance/not-ready/full queue returns 503.

## Signing behavior and current limitation

When `WEBHOOK_HMAC_SECRET` is configured, the configured signature header is required. With the default replay window, a numeric Unix timestamp header must be within `WEBHOOK_REPLAY_WINDOW_SECONDS` (default 300). The verifier uses HMAC-SHA256 and constant-time comparison. For timestamped requests it currently accepts both `HMAC(timestamp + "." + body)` and the legacy `HMAC(body)` form; replay entries are process-local and keyed by the signature alone, so a legacy signature cannot be reused by changing the timestamp header within the replay window. Because the legacy form does not authenticate the timestamp, a captured legacy request can still be replayed once that window has passed. Use only timestamp-prefixed signatures until this compatibility behavior is retired.

If the HMAC secret is absent, requests fail with 503 unless `ALLOW_UNSIGNED_WEBHOOKS=true` is explicitly enabled. Header names and bounds are configured by `WEBHOOK_SIGNATURE_HEADER`, `WEBHOOK_TIMESTAMP_HEADER`, `WEBHOOK_REPLAY_WINDOW_SECONDS`, and `WEBHOOK_MAX_BODY_BYTES`.

## Normalization and persistence

`SolarWindsWebhookNormalizer.Normalize` reads node name, IP, machine type, severity/alert level, event/description, status, and site from the supported SolarWinds payload properties. It maps device hints to the shared domains, bounds normalized strings, and detects recovery wording while rejecting common negations such as “not operational”. The normalized alert level is added to the retained raw JSON for escalation parsing.

`SolarWindsWebhookProcessor` dequeues one message at a time and calls `SolarWindsWebhookCommands`, which parses and normalizes it before `SqliteSolarWindsWebhookStore` writes the alert/resolution and timeline row in one transaction. A known site scopes same-node resolution; if site is missing/Unknown, the store keeps the same-node fallback. Persistence failures are logged and the dequeued body is not retried.

## Durability and restore behavior

The queue is bounded and process-local. A restart can lose requests already acknowledged with HTTP 200 but not yet persisted; senders requiring durable acknowledgment need a persistent inbox. During restore, readiness becomes false, new requests receive 503, and process status reports queue/probe activity.

## Status codes

| Condition | Response |
|---|---|
| Body validated and queued | 200, `status="accepted"` |
| Invalid JSON | 400 |
| Missing/invalid/expired signature | Configured 401 rejection |
| Replayed signature within the replay window | 409 |
| Invalid root shape or more than 100 fields | 422 |
| Body exceeds configured maximum | 413 |
| Restore/not-ready/full queue or signing not configured | 503 |
| Failure before queue acceptance | 500 |
