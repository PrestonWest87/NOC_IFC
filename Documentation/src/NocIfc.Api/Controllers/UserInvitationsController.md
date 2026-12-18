# `NocIfc.Api/Controllers/UserInvitationsController.cs`

**Source:** [`src/NocIfc.Api/Controllers/UserInvitationsController.cs`](../../../../src/NocIfc.Api/Controllers/UserInvitationsController.cs)

## Route and access policy

Route base `/api/v1/user-admin/invitations`; class filters require Settings & Admin and Users & Roles. Every action additionally requires `identity.users.manage`.

- `GET` lists only pending/unexpired invitations.
- `POST` creates an individual invite using the authenticated actor, username/email/role/TTL, creates a registration URL, and queues email after response completion.
- `POST /{inviteId}/resend` rotates/resends a valid invite through the command, returning a fresh registration URL.
- `DELETE /{inviteId}` revokes an unused invitation; missing/used invitations return 404.

URLs use stored `public_app_url`, `PUBLIC_APP_URL`, or local default and URL-encode the raw one-time token. Responses include the registration URL only to the authorized operator; the database stores a hash. Email is sent after the API response ([`DeferredEmail`](../Services/DeferredEmail.md)); send failures are logged, not returned. `UserAdminCommandException` status and structured permission denials are mapped by `CommandFailure`; the controller does not bypass caller-delegation checks in the application layer.
