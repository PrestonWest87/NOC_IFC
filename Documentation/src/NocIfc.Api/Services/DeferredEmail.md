# `NocIfc.Api/Services/DeferredEmail.cs`

**Source:** [`src/NocIfc.Api/Services/DeferredEmail.cs`](../../../../src/NocIfc.Api/Services/DeferredEmail.cs)

## Account notifications after the response

`HttpResponse.SendPlainTextAfterResponse(emailSender, logger, purpose, recipients, subject, body)` registers a `Response.OnCompleted` callback that sends one plain-text message through `IEmailSender`. Delivery time and SMTP failures therefore never change the HTTP response, and public recovery responses stay generic.

A failed `EmailSendResult` or an unexpected exception is logged with the caller's `purpose` label (for example `Invitation email`) and the safe failure reason; recipients, subject, and body are not logged. The send uses `CancellationToken.None` because the request has already finished.

Used by the authentication, account-recovery, recovery-email, recovery-email administration, user-invitation, and legacy administration controllers.
