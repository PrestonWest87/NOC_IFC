# `NocIfc.Infrastructure/Email/SqliteEmailSender.cs`

**Source:** [`src/NocIfc.Infrastructure/Email/SqliteEmailSender.cs`](../../../../src/NocIfc.Infrastructure/Email/SqliteEmailSender.cs)

## Responsibility and public entry points

`SqliteEmailSender` implements `IEmailSender` and `IOperationalEmailSender`. It reads the SMTP relay settings from `system_config` for each message, so saved changes apply across API and Worker processes without restart. Plain-text, HTML, and HTML-with-attachments methods use the standard subject prefix `[NOC FUSION]`; Operational Email supplies its own subject and a MIME alternative body without that prefix.

## Profile and message construction

SMTP uses the configured host/port, sender, and optional username/password. The Gmail sender was removed. Disabled or incomplete settings return a failed `EmailSendResult` before opening an SMTP connection.

Operational Email requires at least one To recipient and creates To/Cc headers plus a text/HTML `multipart/alternative` body. Attachments are attached from the supplied in-memory bytes/content type. The Bcc list is intentionally not added to MIME headers: it is included only in the SMTP envelope recipient set. For normal sends without Bcc, MailKit derives the envelope from message To/Cc.

## Delivery and errors

Port 465 uses implicit TLS. Other ports require STARTTLS. Connections time out after ten seconds.

`SMTP_TLS_VALIDATION` (`SmtpTlsOptions`) selects certificate checking:

- `Strict` (default) validates the certificate chain, host name, and revocation.
- `NoRevocation` skips the online revocation check.
- `None` accepts any certificate, matching the retired Python mailer.

Failures return a failed result and log `SMTP delivery failed server=… port=… reason=…` with the specific cause. Causes include disabled/incomplete settings, timeout, TLS handshake failure, missing STARTTLS, authentication, connection error, or the server's rejection code. For certificate failures, the log includes failed checks (such as a host-name mismatch or `UntrustedRoot`/`RevocationStatusUnknown`), certificate subject/issuer, and the matching fix.

Credentials, recipients, and message content are not logged. A successful send ends with a graceful disconnect. Authentication, timeout, network, recipient, and other SMTP failures return a failed result instead of throwing. Caller cancellation is not treated as a normal timeout.

## Security and dependencies

`ReadProfileAsync` selects only the first `system_config` row and reads stored secrets only inside the sender. UI/settings read responses are separately sanitized. This class is the shared sending path for reports, alerts, recovery notifications, and Operational Email; callers remain responsible for authorized recipients and for recording delivery state only after success.

- [`IEmailSender`](../../NocIfc.Application/Abstractions/Email/IEmailSender.md)
- [`IOperationalEmailSender`](../../NocIfc.Application/Abstractions/Email/IOperationalEmailSender.md)
- [Email operations](../../../operations/OPERATIONS_REFERENCE.md)
