# `NocIfc.Api/Controllers/EmailController.cs`

**Source:** [`src/NocIfc.Api/Controllers/EmailController.cs`](../../../../src/NocIfc.Api/Controllers/EmailController.cs)

## Email operations

Base route `/api/v1/email`.

- `POST broadcast-brief`, `broadcast-global-brief`, `broadcast-internal-brief` accept a recipient address and require either Global Dashboards or Reporting & Briefings page plus `Action: Dispatch Exec Report`. Saved brief lookup, failure-notice exclusion, current risk badge rendering, recipient validation, and sender routing are handled by `BriefBroadcastCommands`.
- `POST regional-sitrep` and `POST hazard-sitrep` require the Regional Grid page and `Action: Send Email`. They pass structured sitrep data to [`RegionalSitrepEmailCommands`](../../NocIfc.Application/Features/Email/RegionalSitrepEmailCommands.md), which builds the HTML and attachments on the server, and return result status/message. Argument limits map to 422.

These are not Operational Email composer routes; they cover saved-brief broadcasts and server-built Regional Grid sitreps. All delivery goes through `IEmailSender` and the SMTP relay. See [Email API](../../../API.md) and [`SqliteEmailSender`](../../NocIfc.Infrastructure/Email/SqliteEmailSender.md).
