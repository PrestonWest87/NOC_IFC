# `OperationalEmailData`

**Source:** [`src/NocIfc.Domain/OperationalEmail/OperationalEmailData.cs`](../../../../src/NocIfc.Domain/OperationalEmail/OperationalEmailData.cs)

## Purpose

Contains the domain records exchanged by Operational Email catalog, composer, scheduling, delivery, and history use cases.

## Contract

The file separates editable template/signature values, immutable message and attachment snapshots, queued messages, scheduled entries, delivery history/details, and linked-source groups. Recipient lists remain split into To/Cc/Bcc; BCC-copy-only and grouping/company fields preserve recipient-scoped message snapshots. `OperationalEmailCancellationResult` distinguishes cancellation, missing rows, in-progress sends, and non-scheduled messages.
