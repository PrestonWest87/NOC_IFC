# `NocIfc.Api/Contracts/OperationalEmailSendContracts.cs`

**Source:** [`src/NocIfc.Api/Contracts/OperationalEmailSendContracts.cs`](../../../../src/NocIfc.Api/Contracts/OperationalEmailSendContracts.cs)

## Send result

`OperationalEmailSendDeliveryResponse` maps one email ID, one persisted delivery ID/status/message/time, and optional company name. `OperationalEmailSendResponse` represents either one send or a grouped Fiber delivery: primary IDs/status/message/time plus optional grouped flag, group ID/company count, message/delivery ID arrays, per-company delivery summaries, and separate circuit-free BCC copy outcomes.

The response preserves partial success: grouped send may include both successful and failed per-company results. `BccCopyDeliveries` is separate so circuit-scoped BCC copies do not get confused with primary To/Cc company deliveries. Message text/recipient routing and audit snapshots are built in application commands before this mapper runs.
