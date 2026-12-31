# `OperationalEmailQueueProcessor`

**Source:** [`src/NocIfc.Application/Features/OperationalEmail/OperationalEmailQueueProcessor.cs`](../../../../../src/NocIfc.Application/Features/OperationalEmail/OperationalEmailQueueProcessor.cs)

## Purpose

Processes due persisted Operational Email sends in the C# Worker.

## Delivery flow

`ProcessDueAsync` atomically claims 1–25 rows with a 20-minute stale threshold. For each claim, it:

1. Reloads the immutable message and attachments.
2. Validates recurrence fields.
3. Refreshes Morning Report text from the latest rolling summary and removes emoji.
4. Snapshots the sender (the provider is always `smtp`) and rendered message.
5. Sends text, HTML, and attachments.
6. Records the outcome and next recurrence.

Provider, settings, or content errors become failed delivery records. Recurring rows advance only after the outcome is recorded. SMTP exceptions become safe failure messages.
