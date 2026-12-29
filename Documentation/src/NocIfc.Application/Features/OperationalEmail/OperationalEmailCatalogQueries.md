# `OperationalEmailCatalogQueries`

**Source:** [`src/NocIfc.Application/Features/OperationalEmail/OperationalEmailCatalogQueries.cs`](../../../../../src/NocIfc.Application/Features/OperationalEmail/OperationalEmailCatalogQueries.cs)

## Purpose

Builds composer template/reference payloads from catalog defaults, contacts, Network Orders, sender settings, and dashboard shift text.

## Behavior

Template reads seed missing shipped defaults, overlay saved rows, derive the sender and readiness (the provider is always `smtp`; ready means SMTP is enabled with a server and sender), add the current Central timezone label, and expose attachment limits (5 files, 5 MiB each, 20 MiB total). Default recipients follow the definition's routing: `CompanyContacts` (Fiber Maintenance) shows Global From plus the saved Cc in Cc and an empty To; `OnpageDirectory` (Fiber Outage ONPAGE) shows Global From as Cc and an empty To; `ToIsGlobalSender` templates (Fiber Outage and follow-ups) show Global From in To. Each `OperationalEmailTemplateView` also carries `Routing` (snake_case, for example `company_contacts`) and `CircuitScopedBcc`, which the composer reads instead of hard-coding template keys. Reference reads load Fiber contacts and Network Orders, with ONPAGE contacts loaded only when requested. Signature reads pass through active/inactive filtering to the store. Morning Report's `shift_analysis` reference is emoji-stripped before it enters the composer.
