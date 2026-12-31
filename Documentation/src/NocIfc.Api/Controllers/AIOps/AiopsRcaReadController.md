# `NocIfc.Api/Controllers/AIOps/AiopsRcaReadController.cs`

**Source:** [`src/NocIfc.Api/Controllers/AIOps/AiopsRcaReadController.cs`](../../../../../src/NocIfc.Api/Controllers/AIOps/AiopsRcaReadController.cs)

## Route group and grants

Controller route prefix `/api/v1`, class requires AIOps RCA page. Actions separately require Active Board, Global Correlation, and Dispatch/Acknowledge/Maintenance grants. All site-bound data/actions pass the current authenticated user to application queries; scope denial returns HTTP 403 with `detail.code=site_scope_denied`.

## Read/action inventory

- `GET /aiops/dashboard`, `/aiops/sites`, `/rca/dashboard`: site-scoped board/site snapshots and compatibility projection.
- `POST /rca/analyze`: `aiops.rca.run` with the Active Board or Predictive Analytics tab (both show its result), invokes correlation engine.
- `POST /rca/acknowledge`, `/rca/dispatch`, `/rca/needs-dispatch`, `/rca/site-maintenance`, `/rca/resolve-site`, `/rca/resolve-alert`: workflow mutations with application-level complete-ID/site checks. Successful mutations broadcast an AIOps WebSocket refresh.
- `POST /rca/send-ticket`, `POST /rca/generate-ticket`: send a plain-text ticket or render a ticket without delivery; both require Dispatch RCA Tickets. Send goes only to the configured Remedyforce ticket address (`RemedyforceTicketEmail`); the request carries no recipient. It marks delivery only after sender success.
- `GET /rca/sitrep` and alias `/aiops/sitrep`: generate a global correlation report and require all-site visibility; the action dispatcher is `POST /rca/sitrep`.
- `PATCH /aiops/sites/{siteId}/acknowledge`: acknowledges a site and refreshes clients.
- `POST /rca/investigate`: sets process-local investigation state for a site the user can access.

Site maintenance body requires `site_name` and boolean `is_maint`; ETR parsing/clearing is handled by the query command. Needs-dispatch requires boolean and active site alerts; resolve and ticket paths return explicit scope errors. The class uses DTO mapping for board/report responses and does not issue SQL. See [RCA API](../../../../reference/API.md), [AIOps data flow](../../../../architecture/DATA_FLOWS.md), and [`AiopsWebSocketHub`](../../Services/AiopsWebSocketHub.md).
