# `EmailAddressRules`

**Source:** [`src/NocIfc.Application/Features/Identity/EmailAddressRules.cs`](../../../../../src/NocIfc.Application/Features/Identity/EmailAddressRules.cs)

## Purpose

Shared syntax and normalization rules for user email addresses and recipient lists.

## Behavior

`IsValid` enforces a 254-character bound and the compiled ASCII email pattern. `NormalizeRecipients` accepts comma/semicolon/newline separators, trims entries, validates each address, and de-duplicates case-insensitively while preserving order. `NormalizeUserEmail` returns the trimmed display form and lowercase normalized form or throws `ArgumentException`.
