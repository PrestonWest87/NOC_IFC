# `OperationalEmailTemplateCommands`

**Source:** [`src/NocIfc.Application/Features/OperationalEmail/OperationalEmailTemplateCommands.cs`](../../../../../src/NocIfc.Application/Features/OperationalEmail/OperationalEmailTemplateCommands.cs)

## Purpose

Applies administrator template-default edits while protecting routing rules encoded by specific templates.

## Validation and persistence

The command accepts only subject/body/To/Cc/Bcc keys, rejects empty updates and unknown templates, validates placeholders/text lengths, and seeds missing defaults before saving. Fiber Outage/Fiber Maintenance To defaults are derived from sender/contact data; Fiber Outage ONPAGE To/Cc are composer-controlled; After-Hours ONPAGE is To-only; Morning Report body must remain `{{shift_analysis}}` with a static subject. Successful changes are audited with the actor ID.
