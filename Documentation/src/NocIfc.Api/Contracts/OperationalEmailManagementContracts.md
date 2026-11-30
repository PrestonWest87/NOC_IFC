# `NocIfc.Api/Contracts/OperationalEmailManagementContracts.cs`

**Source:** [`src/NocIfc.Api/Contracts/OperationalEmailManagementContracts.cs`](../../../../src/NocIfc.Api/Contracts/OperationalEmailManagementContracts.cs)

## Scheduled and delivery-history DTOs

- `OperationalEmailScheduledEmailResponse` exposes message/group/source IDs, template/signature snapshot metadata, recipients, fields, schedule/timezone/run/status/error, and attachment metadata. Nullable message/email IDs are omitted when not set.
- `OperationalEmailScheduleGroupResponse` describes grouped company schedule results; `OperationalEmailScheduleResponse.From` returns the group shape for grouped sends and a single scheduled-email shape otherwise.
- `OperationalEmailDeliveryHistoryResponse` includes provider/sender/signature, To/Cc/Bcc, subject, attachment names, attempted/sent times, and error.
- `OperationalEmailDeliveryDetailResponse` adds rendered body/fields and group/company details for one delivery.
- `OperationalEmailSourceGroupResponse` combines successful company-specific sends into one linked-source selector row with recipient lists and fields.

Date strings are formatted as UTC with `Z`. BCC recipients are included because the Operational Email page grant authorizes sent-history visibility; route class authorization is mandatory. DTOs contain snapshots, not current template defaults. See [`SqliteOperationalEmailStore`](../../NocIfc.Infrastructure/Persistence/Sqlite/SqliteOperationalEmailStore.md).
