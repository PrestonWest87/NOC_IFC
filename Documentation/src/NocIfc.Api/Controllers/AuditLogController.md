# `AuditLogController`

**Source:** [`src/NocIfc.Api/Controllers/AuditLogController.cs`](../../../../src/NocIfc.Api/Controllers/AuditLogController.cs)

- `POST /api/v1/audit-log/access` records SPA page/sub-tab access for the current authenticated session. The application validates that the caller may open the requested page/tab; unauthenticated requests receive 401, missing grants receive structured 403, and malformed page/tab data receives 422.
- `GET /api/v1/audit-log` requires `page.admin` and `tab.admin.audit-log`. It returns paged, newest-first audit entries; `before_id` is the event-ID cursor and `limit` is bounded to 1–200. Optional repeatable `category=` (`account`, `page_views`, `email`, `resources`, `settings`; any match) and `actor_user_id=` narrow the results; invalid values (including a bad `limit` or `before_id`) return 422. `system.admin` holders receive the standard authorization override.

See [API Reference](../../../reference/API.md#audit-log-audit-log) and [Permissions](../../../administration/PERMISSIONS.md).
