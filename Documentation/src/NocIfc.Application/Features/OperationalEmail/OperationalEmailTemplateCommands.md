# `OperationalEmailTemplateCommands`

**Source:** [`src/NocIfc.Application/Features/OperationalEmail/OperationalEmailTemplateCommands.cs`](../../../../../src/NocIfc.Application/Features/OperationalEmail/OperationalEmailTemplateCommands.cs)

## Purpose

Applies administrator template-default edits while protecting routing rules encoded by specific templates.

## Validation and persistence

The command accepts only subject, body, To, Cc, and Bcc keys. It rejects empty updates and unknown templates, validates placeholders and text lengths, and seeds missing defaults before saving.

Recipient rules come from each template definition:

- `ToIsGlobalSender` templates (Fiber Outage and follow-ups) and `CompanyContacts` templates (Fiber Maintenance) reject edits to `default_to`.
- `OnpageDirectory` templates (Fiber Outage ONPAGE) reject edits to `default_to` and `default_cc`.
- `CompanyContacts` `default_cc` must be a valid address list.
- After-Hours ONPAGE supports To only.
- Morning Report's body must remain `{{shift_analysis}}`, and its subject must remain static.

The command audits successful changes with the actor ID.
