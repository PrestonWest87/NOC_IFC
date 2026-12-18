# `NocIfc.Api/Controllers/RecoveryEmailAdminController.cs`

**Source:** [`src/NocIfc.Api/Controllers/RecoveryEmailAdminController.cs`](../../../../src/NocIfc.Api/Controllers/RecoveryEmailAdminController.cs)

## Route and permissions

Route base: `/api/v1/user-admin/email-change-requests`. Class policy requires Settings & Admin plus Users & Roles; list and decision actions also require `Action: Approve Recovery Email Changes`.

`GET` returns the pending recovery-email review queue through `RecoveryEmailRequestResponse`. `POST /{requestId}/decision` requires an authenticated reviewer, explicit `approve`, and reason <=1,000 characters, then delegates account state, self-review, uniqueness, and token checks to `RecoveryEmailCommands`.

Approval returns status `pending_verification` and queues a 24-hour mailbox-verification link to the proposed email. Denial notifies the account's current email if available. URLs use the saved public application URL/config fallback. Notifications are sent after the response ([`DeferredEmail`](../Services/DeferredEmail.md)); failures are logged and do not undo the committed review. Domain conflicts return HTTP 409. Raw verification tokens are sent only by email and are not included in the decision response.
