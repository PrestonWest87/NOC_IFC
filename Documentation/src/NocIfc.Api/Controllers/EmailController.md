# `NocIfc.Api/Controllers/EmailController.cs`

**Source:** [`src/NocIfc.Api/Controllers/EmailController.cs`](../../../../src/NocIfc.Api/Controllers/EmailController.cs)

## Email operations

Base route `/api/v1/email`.

- `POST broadcast-brief`, `broadcast-global-brief`, `broadcast-internal-brief` accept a recipient address and require either Global Dashboards or Reporting & Briefings page plus `Action: Dispatch Exec Report`. Saved brief lookup, failure-notice exclusion, current risk badge rendering, recipient validation, and sender routing are handled by `BriefBroadcastCommands`.
- `POST send` requires `Action: Send Email`; it accepts HTML body and base64 attachment records, validates required fields, maps attachments to the application command, and returns result status/message. Argument/attachment limits map to 422.

These are not Operational Email composer routes; they preserve report broadcast and Regional Grid HTML email contracts. All delivery goes through `IEmailSender` and the selected SMTP/Gmail profile. See [Email API](../../../API.md) and [`SqliteEmailSender`](../../NocIfc.Infrastructure/Email/SqliteEmailSender.md).
