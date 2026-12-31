# `OperationalEmailCatalogQueries`

**Source:** [`src/NocIfc.Application/Features/OperationalEmail/OperationalEmailCatalogQueries.cs`](../../../../../src/NocIfc.Application/Features/OperationalEmail/OperationalEmailCatalogQueries.cs)

## Purpose

Builds composer template/reference payloads from catalog defaults, contacts, Network Orders, sender settings, and dashboard shift text.

## Behavior

Template reads seed missing shipped defaults and overlay saved rows. They derive the sender/readiness, add the current Central time-zone label, and return attachment limits. The provider is always `smtp`. Readiness means SMTP is enabled and has a server and sender. Attachment limits are five files, 5 MiB per file, and 20 MiB total.

Default recipients follow the routing in each template definition:

- `CompanyContacts` (Fiber Maintenance) shows Global From and the saved Cc in Cc, with an empty To.
- `OnpageDirectory` (Fiber Outage ONPAGE) shows Global From in Cc, with an empty To.
- `ToIsGlobalSender` templates (Fiber Outage and follow-ups) show Global From in To.

Each `OperationalEmailTemplateView` includes `Routing` in snake_case, such as `company_contacts`, and `CircuitScopedBcc`. The composer reads these fields instead of hard-coding template keys.

Reference reads load Fiber contacts and Network Orders. They load ONPAGE contacts only when requested. Signature reads pass active/inactive filtering to the store. Before the composer receives the Morning Report `shift_analysis` reference, the query removes emoji.
