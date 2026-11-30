# `IOperationalEmailStore`

**Source:** [`src/NocIfc.Application/Abstractions/OperationalEmail/IOperationalEmailStore.cs`](../../../../../src/NocIfc.Application/Abstractions/OperationalEmail/IOperationalEmailStore.cs)

## Purpose

Persistence contract for Operational Email defaults, signatures, immutable message snapshots, queue claiming, delivery history, and linked-source selectors.

## Contract and transaction boundaries

- Template/signature writes receive actor IDs for auditing; message creation stores recipients, body/fields, signature snapshot, attachments, and schedule in one transaction.
- Delivery creation snapshots sender/provider and message content before the external send. `CompleteDeliveryAsync` records outcome and advances recurring schedules atomically.
- `ClaimDueEmailsAsync` receives current UTC time, stale threshold, and batch limit; `GetProcessingEmailAsync` returns a claimed snapshot for the Worker.
- History/detail methods return only persisted delivery records. Scheduled-message list/cancel methods are separate; an interrupted pre-send claim must still be represented in delivery history by the store implementation.
