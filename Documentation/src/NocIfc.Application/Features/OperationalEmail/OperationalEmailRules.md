# `OperationalEmailRules`

**Source:** [`src/NocIfc.Application/Features/OperationalEmail/OperationalEmailRules.cs`](../../../../../src/NocIfc.Application/Features/OperationalEmail/OperationalEmailRules.cs)

## Purpose

Shared recipient, signature, sender, placeholder, and template-text validation for operational email commands.

## Rules

Recipients accept comma/semicolon separators, at most 100 unique case-insensitive addresses per field, and a 254-character address limit. Signature names are 1–100 characters and contents 1–4,000. Template subjects are at most 500 characters without newlines; bodies are at most 200,000 and may use only fields defined by the template. `GlobalSenderRecipient` chooses Gmail sender/username or SMTP sender from the active provider.
