# `OperationalEmailTemplateCommands`

**Source:** [`src/NocIfc.Application/Features/OperationalEmail/OperationalEmailTemplateCommands.cs`](../../../../../src/NocIfc.Application/Features/OperationalEmail/OperationalEmailTemplateCommands.cs)

## Purpose

Applies administrator template-default edits while protecting routing rules encoded by specific templates.

## Validation and persistence

The command accepts only subject/body/To/Cc/Bcc keys, rejects empty updates and unknown templates, validates placeholders/text lengths, and seeds missing defaults before saving. Recipient rules come from the template definition, not template keys: a `ToIsGlobalSender` template (Fiber Outage and follow-ups) or a `CompanyContacts` template (Fiber Maintenance) rejects a `default_to` edit; an `OnpageDirectory` template (Fiber Outage ONPAGE) rejects `default_to` and `default_cc`; a `CompanyContacts` `default_cc` is validated as an address list; After-Hours ONPAGE is To-only; Morning Report body must remain `{{shift_analysis}}` with a static subject. Successful changes are audited with the actor ID.
