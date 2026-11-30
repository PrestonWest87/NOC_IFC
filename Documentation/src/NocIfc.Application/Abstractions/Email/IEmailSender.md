# `IEmailSender`

**Source:** [`src/NocIfc.Application/Abstractions/Email/IEmailSender.cs`](../../../../../src/NocIfc.Application/Abstractions/Email/IEmailSender.cs)

## Purpose

Transport port for plain-text, HTML, and attachment email used by reports, alerts, and tickets.

## Contract

`EmailSendResult` reports success plus a safe message; `EmailAttachment` carries filename, MIME type, and bytes. Each send operation receives an explicit recipient and cancellation token. Active SMTP/Gmail provider selection is handled by the infrastructure sender.
