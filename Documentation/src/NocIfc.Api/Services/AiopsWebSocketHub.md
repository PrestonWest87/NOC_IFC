# `NocIfc.Api/Services/AiopsWebSocketHub.cs`

**Source:** [`src/NocIfc.Api/Services/AiopsWebSocketHub.cs`](../../../../src/NocIfc.Api/Services/AiopsWebSocketHub.cs)

## Connection contract and authorization

`AiopsWebSocketHub` is both the `/ws` connection handler and a hosted publisher. It accepts only WebSocket upgrade requests and reads the compatibility token from the `token` query parameter. A connection is admitted only when the resolved active user holds `page.aiops-rca` and `tab.aiops-rca.board` (administrators hold every permission). A refused connection or command is logged at Warning with the user, the missing permission, and the target (FR-022). Restore maintenance rejects/close sessions with service-restart status; the hub uses the shared restore writer gate for authentication, commands, revalidation, and broadcasts.

Sessions re-resolve the token immediately before each command and every 30 seconds; revoked/disabled users or removed board grants are closed with policy violation. User grants are refreshed on the client after successful revalidation. `CanAccessSiteAsync` resolves the current dashboard site set and compares exact site names; administrators hold every site type.

## Messages and command behavior

Client frames must be text, strict UTF-8, and at most `WEBSOCKET_MAX_MESSAGE_BYTES` (default 65,536). Non-text, invalid UTF-8, or oversize frames are closed with specific WebSocket status; malformed JSON/non-object/unknown command is ignored. Messages with more than ten distinct top-level fields are ignored.

Supported commands are `INVESTIGATING_UPDATE` and `RCA_UPDATE`; both require `aiops.tickets.dispatch`. `INVESTIGATING_UPDATE` also requires the sender to access the named site; its payload is broadcast only to connected users who can access that same site. `RCA_UPDATE` has no site field and broadcasts to board-authorized clients. Permission/site denials send a structured `error` frame; send failures drop the client.

## Server-to-client updates

Every ten seconds, while clients exist and no restore is active, the hub obtains a restore background-writer lease, loads one dashboard snapshot per distinct connected user, and sends the user's authorized alerts/events/outages/active issue counts. `BroadcastRefreshAsync` sends a compact `{type:"RCA_UPDATE"}` hint after mutations. Concurrent sends are serialized per client by `SendLock`; each send/close has a three-second timeout. Failed sends abort/remove clients.

`CloseAllAsync` is used by restore before writer quiescence. It closes registered sockets and removes them; unregistered/failed sockets are aborted. The hub's client registry, active sockets, and broadcast state are process-local.

See [WebSocket API contract](../../../reference/API.md) and [`AiopsDashboardQueries`](../../NocIfc.Application/Features/AIOps/AiopsDashboardQueries.md).
