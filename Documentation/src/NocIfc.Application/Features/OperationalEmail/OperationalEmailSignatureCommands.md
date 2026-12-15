# `OperationalEmailSignatureCommands`

**Source:** [`src/NocIfc.Application/Features/OperationalEmail/OperationalEmailSignatureCommands.cs`](../../../../../src/NocIfc.Application/Features/OperationalEmail/OperationalEmailSignatureCommands.cs)

## Purpose

Validates and manages administrator-defined reusable email signatures.

## Create/update rules

Names/content pass `OperationalEmailRules.ValidateSignature`; an inactive signature cannot be default. Updates require at least one recognized provided field and merge omitted values from the existing row. Deactivating clears default state. The store records the actor and preserves sent/scheduled signature snapshots independently of later edits.
