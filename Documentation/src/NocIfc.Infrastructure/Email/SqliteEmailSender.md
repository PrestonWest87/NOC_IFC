# `NocIfc.Infrastructure/Email/SqliteEmailSender.cs`

**Source:** [`src/NocIfc.Infrastructure/Email/SqliteEmailSender.cs`](../../../../src/NocIfc.Infrastructure/Email/SqliteEmailSender.cs)

## Responsibility and public entry points

`SqliteEmailSender` implements `IEmailSender` and `IOperationalEmailSender`. It reads the current active profile from `system_config` for each message, so saved SMTP/Gmail provider changes apply across API and Worker processes without restart. Plain-text, HTML, and HTML-with-attachments methods use the standard subject prefix `[NOC FUSION]`; Operational Email supplies its own subject and a MIME alternative body without that prefix.

## Provider selection and message construction

The saved `active_smtp_provider` selects SMTP or Gmail. Missing provider defaults to SMTP. SMTP uses the configured host/port, sender, optional username/password; Gmail uses `smtp.gmail.com:587`, OAuth client/refresh-token fields, and OAuth2 authentication from [`GmailOAuthTokenProvider`](GmailOAuthTokenProvider.md). Disabled/incomplete/unsupported profiles return a failed `EmailSendResult` before opening an SMTP connection.

Operational Email requires at least one To recipient and creates To/Cc headers plus a text/HTML `multipart/alternative` body. Attachments are attached from the supplied in-memory bytes/content type. The Bcc list is intentionally not added to MIME headers: it is included only in the SMTP envelope recipient set. For normal sends without Bcc, MailKit derives the envelope from message To/Cc.

## Delivery and errors

Every connection uses STARTTLS and a ten-second timeout. Gmail refreshes an access token just before SMTP authentication. Successful send is followed by graceful disconnect and returns success. OAuth errors are returned using their safe message; authentication, timeout, network, recipient, and other SMTP failures return a failed result rather than throwing. Caller cancellation is not treated as an ordinary timeout.

## Security and dependencies

`ReadProfileAsync` selects only the first `system_config` row and reads stored secrets only inside the sender. UI/settings read responses are separately sanitized. This class is the shared sending path for reports, alerts, recovery notifications, and Operational Email; callers remain responsible for authorized recipients and for recording delivery state only after success.

- [`IEmailSender`](../../NocIfc.Application/Abstractions/Email/IEmailSender.md)
- [`IOperationalEmailSender`](../../NocIfc.Application/Abstractions/Email/IOperationalEmailSender.md)
- [Email operations](../../../OPERATIONS_REFERENCE.md)
