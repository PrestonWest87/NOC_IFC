# `NocIfc.Webhook/SolarWindsWebhookProcessor.cs`

**Source:** [`src/NocIfc.Webhook/SolarWindsWebhookProcessor.cs`](../../../src/NocIfc.Webhook/SolarWindsWebhookProcessor.cs)

## Types and responsibilities

This file contains two `BackgroundService` implementations and the thread-safe `WebhookReadinessState`:

- `SolarWindsWebhookProcessor` reads from the single-reader [`SolarWindsWebhookQueue`](SolarWindsWebhookQueue.md), creates a fresh async DI scope for each body, and invokes `SolarWindsWebhookCommands` to parse/map and persist it.
- `SolarWindsWebhookStatusWorker` probes SQLite, gates readiness during restore, and publishes queue/probe activity to the shared restore coordinator.
- `WebhookReadinessState` stores readiness and active-probe counters using volatile/interlocked operations.

## Processing and failure behavior

Each dequeued message is processed independently. A persistence exception is logged and the worker continues to the next item; host cancellation is rethrown. `queue.CompleteOne()` runs in `finally`, so success, failure, and cancellation all release one pending slot. There is no retry or durable inbox at this layer: payloads accepted into the in-memory channel are not replayed after process loss.

## Readiness and restore drain

The status worker begins with readiness false, attempts a SQLite check immediately, and retries every five seconds. A restore request forces readiness false. `TryBeginProbe` checks maintenance before incrementing and rechecks after incrementing to close the race where restore begins concurrently; if restore won, it releases the probe count and refuses to start. Active queue items plus probes are published as `draining` during maintenance and `paused` when none remain, otherwise as `running`.

Probe exceptions set readiness false and are logged as warnings. Status-publication errors are also warnings and do not terminate either hosted service. The HTTP handler reads only `WebhookReadinessState.IsReady`; therefore liveness may remain healthy while webhook admission returns 503 awaiting SQLite.

## Related code

- [`Program`](Program.md) maps `/health` and `/webhook/solarwinds` and registers these services.
- [`IRestoreMaintenanceControl` reference](../NocIfc.Application/Abstractions/BackupRestore/IRestoreMaintenanceControl.md) describes the cross-process restore contract.
