# Hook: `web/src/hooks/useSystemStatus.ts`

**Source:** [`web/src/hooks/useSystemStatus.ts`](../../../../web/src/hooks/useSystemStatus.ts)

## `useSystemStatus()`

React Query hook for `GET /system/status` (query key `system-status`), shared by the status bar ([`CoreServicesWidget`](../components/widgets/README.md)), the backup band ([`SystemMarquee`](../components/SystemMarquee.md)), and the AI/email switches below. It polls every 15 seconds, every 3 seconds while a backup is running, also in background tabs, and does not retry a failed request (the next poll is the retry). Response fields are described on [`SystemStatusController`](../../../src/NocIfc.Api/Controllers/SystemStatusController.md).

Exported types: `SystemStatus`, `Health` (`ok`, `paused`, `stale`, `unknown`), `ProcessHealth`, and `ActiveBackup`.

## `useIntegrations()`

Returns `{ ai, email }`: whether AI and outbound email are switched on. Only an explicit `false` turns one off, so a failed or pending status read never blocks an action. Pages disable AI or send buttons with the tooltip text `AI_OFF` ("AI is disabled.") or `EMAIL_OFF` (names Administration → AI & integrations) and show [`AiOffState`](../components/AiOffState.md) in place of missing AI content.
