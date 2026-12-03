# `NocIfc.Api/Contracts/AiopsDashboardContracts.cs`

**Source:** [`src/NocIfc.Api/Contracts/AiopsDashboardContracts.cs`](../../../../src/NocIfc.Api/Contracts/AiopsDashboardContracts.cs)

## Request adapters

`RcaDispatchRequest` carries alert IDs and dispatch flag. `RcaSendTicketRequest` carries site/priority/plain-text/alert IDs/SLA with legacy defaults; the recipient comes from settings, not the request. `RcaGenerateTicketRequest.ToInput()` translates selected cluster JSON into typed site metadata, domains, patient-zero time, and compact alert rows; missing fields use explicit fallback labels and arbitrary JSON objects are stringified as text.

## Response adapters

This file defines the AIOps surface: alert rows including raw payload/workflow metadata; timeline events; regional outages; site cards; board/RCA dashboard envelopes; RCA dependency/cluster/root-cause outputs; fleet outages; and optional chronic node/site insights. Raw alert payload JSON is parsed into `JsonNode`; malformed/empty payload becomes `null` rather than failing the board response.

`AiopsDashboardResponse.From` omits `alert_count` and `active_issue_counts` for administrators (their UI already has the unrestricted board shape), while non-admin users receive both. `RcaDashboardResponse` always includes site-filtered locations, active issue counts, and process-local investigating-site names. `AiopsRcaAnalysisResponse` emits chronic insight arrays only when `CanViewChronicInsights`; otherwise `chronic_insights` is empty. Root cause is serialized as the legacy seven-position array per cluster, which the React RCA view consumes positionally.

These serializers are compatibility boundaries. Do not reorder root-cause array fields or rename legacy labels such as `Total Incidents (60 Days)` without updating the frontend and API contract.
