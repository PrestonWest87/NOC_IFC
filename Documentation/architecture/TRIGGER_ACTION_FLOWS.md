# C# Triggers and Action Flows

This page maps the main external, browser, WebSocket, and scheduler triggers to their active C# entry points. Exact HTTP routes and permission keys are in [API](../reference/API.md) and [Permissions](../administration/PERMISSIONS.md).

## Browser REST request

```text
React API client
  -> Nginx /api proxy
  -> SessionAuthenticationMiddleware (public-route check or session resolution)
  -> MVC controller + page/tab/action filters
  -> Application feature command/query
  -> Infrastructure store/provider
  -> shared SQLite or external service
  -> response contract
```

Controllers bind and map errors/status codes. Application use cases own validation and business decisions; Infrastructure owns SQL and provider protocol details.

## Audit log

`Layout` posts one `page_viewed` event when an authenticated user enters a workspace page or changes its URL-backed sub-tab. The API validates the page route and any restricted tab against the permission catalog and the caller's grants before `SqliteAuditLogStore` writes the event to `account_audit_events`. The Administration → Audit Log tab reads that table through a paged endpoint that requires `page.admin` and `tab.admin.audit-log`; existing account, resource, settings, and Operational Email change events appear in the same list.

## Authentication and account recovery

- Login calls `AuthenticationService.AuthenticateAsync`, verifies the stored BCrypt hash, and creates a database-backed session. `/auth/me` resolves the current session on later requests.
- Invitation creation stores only a capability-token hash and emails the one-time registration link. Registration validates/consumes the invitation and creates the user and initial session transactionally.
- Password-reset requests are generic to the caller, rate-checked by the recovery store, and sent to authorized reviewers. Approval stores a one-time token hash; completion validates the token before hashing and changing the password, then revokes sessions.
- Recovery-email changes require reviewer approval and separate mailbox verification before the address becomes trusted for recovery.

## SolarWinds and scheduled escalation

```text
SolarWinds POST :8100
  -> body-size / signature / JSON checks
  -> bounded process-local webhook queue
  -> SolarWindsWebhookNormalizer
  -> SQLite alert or resolution + timeline transaction
  -> Worker tiered_alert_escalation job
  -> RCA clustering + ticket/page policy
  -> configured sender
  -> mark ticket/page only after delivery success
```

The webhook acknowledgment follows in-memory enqueue, not durable SQLite persistence. See [Webhook](../operations/WEBHOOK.md) for the current queue/signature boundary.

## Regional and threat ingestion

The Worker scheduler calls `ScheduledJobExecutor`; each job invokes the same application use case used by a manual sync route. RSS candidates, CISA KEVs, cloud status, crime, telemetry, and regional hazard data flow to their SQLite stores. Article enrichment and map compilation are separate flows; see [Data Flows](DATA_FLOWS.md).

## AIOps REST and WebSocket

- Board/site reads require AIOps page and Active Board grants; application queries filter site names by the user's allowed site types.
- Acknowledge, dispatch, needs-dispatch, maintenance, and resolve actions validate scope before transactional updates.
- WebSocket connection requires a valid session plus Active Board access. Client commands are re-authorized and the session is periodically revalidated; restore maintenance closes sockets and drains writers.
- Manual ticket send validates site and alert-ID scope before sending. It records dispatch only after the email sender succeeds.

## Reports and Operational Email

- Brief/report endpoints check page/tab/action grants, create a process-local generation ID, and report staged progress. Completed content is persisted only after required LLM batches succeed.
- Broadcast endpoints read saved briefs/reports, validate recipients, render escaped HTML, and call the active email sender.
- Operational Email validates the selected template, fields, recipient routing, source-message link, signature, and attachments; it stores a message snapshot before send/schedule. The Worker claims due rows, creates a delivery snapshot, sends, records outcome, and advances recurring schedules using America/Chicago time.

## Backup and restore

A user with `backup.manage` uploads an encrypted backup. The API streams it to the shared staging directory.

The `restore-preparer` Migrator container checks the staged copy, applies migrations, and invalidates restored credentials. It publishes one of these states: queued, preparing, ready, or error. The user can start restore only after preparation finishes successfully.

`RestoreCoordinator` then:

1. Shows every SPA client that a restore is active.
2. Waits for backup and preparation file operations to finish.
3. Enters maintenance and drains Worker and Webhook writers.
4. Takes a safety snapshot before restore.
5. Installs the prepared database with an atomic rename and rollback sidecars.

See [Maintenance](../operations/MAINTENANCE.md) for the operator procedure.
