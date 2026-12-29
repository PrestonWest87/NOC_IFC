# `OperationalEmailQueueProcessor`

**Source:** [`src/NocIfc.Application/Features/OperationalEmail/OperationalEmailQueueProcessor.cs`](../../../../../src/NocIfc.Application/Features/OperationalEmail/OperationalEmailQueueProcessor.cs)

## Purpose

Processes due persisted Operational Email sends in the C# Worker.

## Delivery flow

`ProcessDueAsync` atomically claims 1–25 rows and passes a 20-minute stale threshold. Each claim reloads its immutable message/attachments, validates recurrence fields, refreshes and emoji-cleans Morning Report text from the latest rolling summary, snapshots the sender (provider is always `smtp`) and rendered message, sends text/HTML plus attachments, then records outcome and next recurrence. Provider/settings/content errors become failed delivery records; recurring rows advance only after result recording. SMTP exceptions are converted to a safe failure message.
