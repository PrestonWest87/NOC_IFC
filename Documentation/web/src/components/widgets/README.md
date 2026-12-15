# `web/src/components/widgets/`

**Source:** [`web/src/components/widgets/`](../../../../../web/src/components/widgets/)

Status-bar widgets rendered by [`Layout`](../Layout.md) in the app header. Layout decides which widgets a user sees; the visible behavior (what each shows and when) is described there. This page records each file's contract.

| File | Exports | Contract |
|---|---|---|
| `ClockWidget.tsx` | `ClockWidget` | Central Time with seconds and date, plus Eastern and UTC without seconds, re-rendered every second in isolation. Starts in the account's `clock_24h` format; selecting it toggles 12/24-hour for the session, and a changed account preference replaces the session toggle. The button's accessible name reads all three times. |
| `CloudWidget.tsx` | `CloudWidget` | Count of active cloud incidents from `useActiveCloudOutages` (`pages/threat-telemetry/cloud.ts`), filtered by `activeIncidents` (maintenance excluded); lists up to five, then "+N more". Selecting it opens `/threat-telemetry?tab=cloud`. Render only for users with the Threat Telemetry page and Cloud Services tab grants, which the endpoint requires. |
| `CoreServicesWidget.tsx` | `CoreServicesWidget({ showLiveFeed, showCloud })` | One "Services" metric: OK count out of API, Database, Worker, Webhook, optional Live feed, and optional SAP/AWS/Azure incidents. Reads [`useSystemStatus`](../../hooks/useSystemStatus.md). A 503 `restore_in_progress` counts as maintenance (yellow chip), not an outage; any other HTTP answer below 500 means the API is reachable. Heartbeat age is computed from two server timestamps (`checked_at − updated_at`), so browser clock skew does not matter. SAP is left out when `GET /threat/cloud-provider-config` reports it unconfigured. |
| `StatusMetric.tsx` | `StatusMetric`, `Level` | Dot (overall level), label, and short value with a tooltip listing each part at its own level. Levels are `ok`, `warn` (Degraded), `down` (pulsing), `unknown`. The accessible name repeats the tooltip text, because the tooltip is hidden from assistive technology. |
