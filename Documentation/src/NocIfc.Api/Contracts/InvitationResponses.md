# `NocIfc.Api/Contracts/InvitationResponses.cs`

**Source:** [`src/NocIfc.Api/Contracts/InvitationResponses.cs`](../../../../src/NocIfc.Api/Contracts/InvitationResponses.cs)

## Types

- `PendingInvitationResponse` maps invitation ID, username, email, role, creation/expiry, creator, and revocation timestamp for the authorized Users & Roles queue. It contains no token/hash.
- `InvitationDeliveryResponse` carries create/resend status, optional delivery status and identity fields (omitted from JSON when null), a registration URL, and expiry. Create returns username/email/role and `delivery_status=queued`; resend may omit those fields.

All wire properties use explicit snake_case. `queued` means the email send is registered for response completion, not confirmed SMTP delivery. See [`UserInvitationsController`](../Controllers/UserInvitationsController.md).
