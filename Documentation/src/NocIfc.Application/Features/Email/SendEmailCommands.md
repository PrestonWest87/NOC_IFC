# `SendEmailCommands`

**Source:** [`src/NocIfc.Application/Features/Email/SendEmailCommands.cs`](../../../../../src/NocIfc.Application/Features/Email/SendEmailCommands.cs)

## Purpose

Validates and sends HTML situation reports with optional decoded attachments.

## Bounds and effects

The request is limited by recipient, subject, body, attachment count, filename/content-type lengths, base64 size, and 5 MiB per attachment. Filenames are reduced to a basename. Invalid base64 or oversized content returns a failed `EmailSendResult`; valid content is sent through `IEmailSender.SendHtmlWithAttachmentsAsync`. Route-level permission and recipient authorization remain in the API/controller boundary.
