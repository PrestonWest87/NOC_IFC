# `SiteContactRules`

**Source:** [`src/NocIfc.Application/Features/Settings/SiteContactRules.cs`](../../../../../src/NocIfc.Application/Features/Settings/SiteContactRules.cs)

## Purpose

Shared optional normalization for site, incident-crew-group, and other application contact name, phone, and email fields. Crew-type configuration itself stores no contact values.

## Rules

Values are trimmed; empty values become `null`; control characters and lengths over 128/64/254 characters are rejected. Email accepts one address. Phone accepts international-style digits, optional leading `+`, common separators, balanced parentheses, and an optional extension, with 7–15 core digits.
