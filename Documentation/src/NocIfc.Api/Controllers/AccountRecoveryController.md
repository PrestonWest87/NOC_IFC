# `NocIfc.Api/Controllers/AccountRecoveryController.cs`

**Source:** [`src/NocIfc.Api/Controllers/AccountRecoveryController.cs`](../../../../src/NocIfc.Api/Controllers/AccountRecoveryController.cs)

## Route and authorization

Controller route is `/api/v1/user-admin/recovery-requests`. Class filters require the Settings & Admin page and Users & Roles tab; listing/decision additionally require `Action: Review Account Recovery Requests`.

- `GET /user-admin/recovery-requests` returns the pending reset-review queue mapped to sanitized `PasswordResetRequestResponse` DTOs.
- `POST /user-admin/recovery-requests/{requestId}/decision` requires authenticated reviewer identity, a non-null decision, and reason length <=1,000. It delegates self-approval/account/email policy to `AccountRecoveryCommands`.

Approval constructs a one-hour reset link from the saved public app URL, configuration fallback, or local default and queues delivery after the response with [`DeferredEmail`](../Services/DeferredEmail.md). Denial may notify the verified account email; blank reasons use a generic contact-admin notice. Email failures are logged after the HTTP response and do not roll back a recorded review.

Application recovery conflicts map to 409. This controller never includes token hashes in responses; raw reset capability exists only in the approval email. See [recovery API](../../../API.md) and [`AccountRecoveryCommands`](../../NocIfc.Application/Features/Identity/AccountRecoveryCommands.md).
