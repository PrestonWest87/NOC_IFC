# `NocIfc.Webhook/SolarWindsWebhookQueue.cs`

**Source:** [`src/NocIfc.Webhook/SolarWindsWebhookQueue.cs`](../../../src/NocIfc.Webhook/SolarWindsWebhookQueue.cs)

## Contract

`SolarWindsWebhookMessage` carries the validated request body bytes. `SolarWindsWebhookQueue` exposes a bounded `ChannelReader` with one consumer and non-blocking `TryEnqueue`; HTTP callers receive a service-unavailable result instead of waiting for queue capacity.

## Capacity and accounting

Capacity is `clamp(64 MiB / MaxBodyBytes, 1, 64)`, so the channel's nominal queued-body memory budget is approximately 64 MiB, with limits of 1–64 entries. Each body was already individually bounded by `WebhookSecurityOptions`. `Pending` counts queued plus currently processing messages, not only channel contents; it is used when reporting restore drain state.

Enqueue checks restore maintenance before incrementing and again before writing. If maintenance begins or the bounded channel rejects the write, it decrements the pending count and returns false. `CompleteOne` uses a compare/exchange loop and never decrements below zero. The processor calls it in a `finally` block for every dequeued body.

## Durability boundary

The channel is in-memory and scoped to the webhook process. HTTP 200 means accepted into this queue, not persisted. A process restart can lose pending bodies; adding durable inbox/replay recovery requires an explicit storage and sender-retry contract. The source carries a `shortcut:` comment documenting this limit.

## Related code

- [`Program`](Program.md) converts a false enqueue result into HTTP 503.
- [`SolarWindsWebhookProcessor`](SolarWindsWebhookProcessor.md) owns consumption and pending-count completion.
