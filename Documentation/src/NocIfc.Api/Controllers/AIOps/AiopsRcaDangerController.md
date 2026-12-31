# `NocIfc.Api/Controllers/AIOps/AiopsRcaDangerController.cs`

**Source:** [`src/NocIfc.Api/Controllers/AIOps/AiopsRcaDangerController.cs`](../../../../../src/NocIfc.Api/Controllers/AIOps/AiopsRcaDangerController.cs)

## AIOps clear actions

Base route `/api/v1/rca`, requires the Settings & Admin page, `tab.admin.danger`, and `aiops.data.clear` on both endpoints (the Administration Danger zone section calls them). `POST /clear-events` clears timeline events; `POST /nuke-alerts` clears active SolarWinds alerts. Successful clears publish a WebSocket refresh and return `{status:"ok"}`.

The controller delegates to `DangerZoneCommands`, which uses an explicit persistence allowlist. It does not expose generic table clearing or require only the Settings tab; the exact paired page/tab/action grants are part of the authorization contract. See [Danger Zone API](../../../../reference/API.md).
