# `NocIfc.Infrastructure/Persistence/Sqlite/SqliteOperationalEmailStore.cs`

**Source:** [`src/NocIfc.Infrastructure/Persistence/Sqlite/SqliteOperationalEmailStore.cs`](../../../../../src/NocIfc.Infrastructure/Persistence/Sqlite/SqliteOperationalEmailStore.cs)

## Persistence model

Implements `IOperationalEmailStore` for `operational_email_templates`, `operational_email_signatures`, `operational_emails`, `operational_email_attachments`, `operational_email_deliveries`, and audit rows. Message rows retain rendered subject/body/fields, To/Cc/Bcc, schedule metadata, signature snapshot, source/group identifiers, processing state, and recurrence state. Attachments are stored as bytes on the parent message and delivered-history records retain names/metadata, not a second copy of the binary data.

## Shared template defaults and signatures

`EnsureTemplateDefaultsAsync` inserts only missing template keys in one transaction; existing administrator-customized defaults are never overwritten at startup. `GetTemplateDefaultsAsync` returns all templates in ID order. `UpdateTemplateDefaultsAsync` accepts only `default_subject`, `default_body`, `default_to`, `default_cc`, and `default_bcc`; it updates actor/time and writes an audit event containing the template key and changed field names, never the text or recipients.

Signature reads optionally include inactive signatures and order by name/ID. Create/update enforce case-insensitive unique names within the transaction. Choosing a default clears previous defaults; an inactive signature cannot remain default. Every mutation records actor/time and an audit row. The service snapshots signature ID/name/content onto the email row at composition time so later signature edits/deactivation do not alter sent or scheduled content.

## Creating messages and delivery snapshots

`CreateEmailAsync` serializes fields and recipient lists as JSON, writes all message metadata and attachment bytes in one transaction, then writes a row-count-free audit event containing only email ID/template/schedule type. Initial status is `processing` for immediate send, `active` for daily/weekly recurrence, and `scheduled` for one-time scheduled send. Immediate messages receive `processing_started_at` at creation.

`CreateDeliverySnapshotAsync` requires the parent to be `processing`. It captures sender provider/address, recipients (including stored BCC), signature metadata, rendered subject/body/fields, attachment names, and attempted time into a new `sending` delivery row. The snapshot is immutable for that attempt. `CompleteDeliveryAsync` updates the matching delivery and parent in one transaction, truncating error text to 2,000 characters; sent attempts set `sent_at`/`last_sent_at`, failed attempts retain error. A daily/weekly parent stays `active` only when the caller supplied a next run; otherwise the parent becomes terminal (`sent`/`failed`). Success/failure audit details include IDs/template only.

## Linked source messages and schedule management

`GetSuccessfulSourceMessagesAsync` returns only source rows with a successful delivery and allowed template key. For grouped messages it expands by `group_id`; callers choose whether to include BCC-only copies. This lets a linked update resolve per successfully delivered company without treating a failed/missing group member as a source.

`GetScheduledEmailsAsync` lists one-time/daily/weekly rows in scheduled/active/processing state, ordered by next run, with caller limit clamped to 1–250 and attachment metadata loaded in a second query. `GetScheduledEmailsByIdsAsync` deduplicates and takes at most 250 IDs. `CancelScheduledEmailAsync` transitions only `scheduled`/`active` rows to cancelled, clears next run, and audits; otherwise it returns NotFound, InProgress, or NotScheduled based on the observed state.

## Claim, retry, and interrupted-send recovery

`ClaimDueEmailsAsync(nowUtc, staleAfter, limit)` runs recovery and new claims in a single transaction. It first finds `processing` messages older than the cutoff. The latest `sending` delivery is marked failed with an “outcome could not be confirmed” error; if no delivery snapshot exists, a failed `unknown`-provider delivery is synthesized from the current message snapshot. Daily/weekly rows with valid recurrence metadata are reactivated at the next Central-time occurrence; malformed recurrence is marked failed for operator review. One-time/interrupted rows become failed because the store cannot prove whether SMTP delivered the previous attempt.

It then selects due `scheduled`/`active` messages, bounded to 1–25, and atomically claims each as `processing` with a start timestamp before commit. This is safe across competing Worker instances sharing SQLite. The store does not automatically retry an uncertain one-time delivery.

`GetProcessingEmailAsync` loads the queued message plus attachment bytes only when status is processing. `UpdateProcessingEmailContentAsync` updates body/fields only under the same processing precondition; this is used for Morning Report's delivery-time source refresh, while ordinary scheduled content stays snapshotted.

## History and source grouping

History list clamps to 1–250 and returns delivery/provider/sender/signature/recipient/subject/attachment-name/time/error snapshots; BCC is returned only to an authorized Operational Email caller. Detail returns body, fields, group/company, recipient lists, and delivery status for one delivery ID. `GetSentSourceGroupsAsync` selects the latest successful delivery per message, excludes BCC-only copies as primary sources, includes successful BCC recipients when reconstructing grouped source context, deduplicates recipient/field values case-insensitively, and merges company-specific order/location/contact fields for the UI selector.

JSON deserialization for fields, recipient arrays, attachments, and history is intentionally localized in this store. Request bounds, page grants, template rules, sender policy, linked-message semantics, recurrence/DST math, and send success/failure orchestration live in the Operational Email application feature. See [Operational Email data flow](../../../../architecture/DATA_FLOWS.md) and [`OperationalEmailQueueProcessor`](../../../NocIfc.Application/Features/OperationalEmail/OperationalEmailQueueProcessor.md).
