# `NocIfc.Api/Contracts/EmailContracts.cs`

**Source:** [`src/NocIfc.Api/Contracts/EmailContracts.cs`](../../../../src/NocIfc.Api/Contracts/EmailContracts.cs)

## Email request DTOs

`EmailAttachmentRequest` maps filename/content type/base64 bytes; defaults are `attachment`, `application/octet-stream`, and empty base64. `SendEmailRequest` contains To, subject, HTML body, and attachment list. `BriefBroadcastRequest` contains the target `email`/recipient string used by saved-brief broadcasts.

These are transport types only. `EmailController` checks null/shape, `SendEmailCommands` decodes/validates attachment size and recipients, and `BriefBroadcastCommands` resolves saved briefs and sender policy. Do not treat this generic HTML email endpoint as Operational Email, which has separate template, BCC envelope, and immutable delivery snapshot contracts.
