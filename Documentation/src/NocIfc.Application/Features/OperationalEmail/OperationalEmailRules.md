# `OperationalEmailRules`

**Source:** [`src/NocIfc.Application/Features/OperationalEmail/OperationalEmailRules.cs`](../../../../../src/NocIfc.Application/Features/OperationalEmail/OperationalEmailRules.cs)

## Purpose

Shared recipient, signature, sender, placeholder, and template-text validation for operational email commands.

## Rules

Recipients are parsed by [`EmailAddressRules.ParseList`](../Identity/EmailAddressRules.md): comma/semicolon separators, unique case-insensitive addresses, a 254-character address limit, and no recipient-count limit. `OperationalEmailSendCommands` bounds each recipient field to 200,000 characters as a request-size limit. Signature names are 1–100 characters and contents 1–4,000. Template subjects are at most 500 characters without newlines; bodies are at most 200,000 and may use only fields defined by the template. `GlobalSenderRecipient` parses the SMTP sender address.
