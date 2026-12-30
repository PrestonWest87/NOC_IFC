# `OperationalEmailSendCommands`

**Source:** [`src/NocIfc.Application/Features/OperationalEmail/OperationalEmailSendCommands.cs`](../../../../../src/NocIfc.Application/Features/OperationalEmail/OperationalEmailSendCommands.cs)

## Purpose

Validates, renders, groups, snapshots, sends, and schedules all Operational Email templates, including Fiber Incident Update when called by the incident-scoped communication use case.

## Composition flow

`ComposeAsync` checks request bounds/template key, seeds and reads defaults, resolves the SMTP sender, loads only required Fiber/ONPAGE/Network Order directories, chooses the signature, validates attachments, resolves linked source messages, prepares recipient-specific messages, and collapses duplicate circuit-free BCC copies. All messages are fully prepared before persistence/delivery.

## Template/source behavior

- Fiber Maintenance requires selected configured Network Orders, groups rows by company, maps each company to Fiber contacts, requires every company mapping, sends company contacts in To, and includes Global From in Cc.
- `ResolveRecipients` switches on the template's `Routing` value; each case is pinned by routing tests in `OperationalEmailSendCommandsTests`.
- Fiber Outage groups selected records by company. Network Order/A/Z details are kept within the matching company's message. Circuit-bearing BCC copies are split by recipient association; unmatched recipients receive circuit-free copies.
- Fiber Outage ONPAGE validates To against the ONPAGE directory and uses Global From in Cc. After-Hours ONPAGE rejects Cc/Bcc and uses To-only mode.
- Maintenance Start/Cancelled/Complete and Fiber Outage Update/Resolution require a successfully sent compatible source. When the source is a grouped send, the follow-up fans out to every message in the group; each keeps its source company's data, and the operator may change only the fields in the template definition's `LinkedEditableFields` (none for Maintenance Start; Maintenance Cancelled permits only its required reason).
- Morning Report uses the latest Global Dashboard shift analysis after emoji cleanup; queued delivery refreshes and sanitizes it at send time. Signatures and message fields are snapshotted for schedules.

## Validation and side effects

Requests allow at most 40 fields, 5 attachments, 5 MiB each/20 MiB total, 200,000 recipient characters per field (no recipient-count limit), 500-character subjects, and 200,000-character bodies. Template tokens must be known, date fields use `MM/dd/yy hh:mm tt`, and HTML alternatives encode the body before bolding structured Network Order/Circuit identifiers. Immediate messages and delivery snapshots are persisted before sending; each result is recorded independently. Schedule creation validates Central recurrence, persists one snapshot per company/copy, and returns grouped IDs/next-run metadata.
