# `NocIfc.Api/Contracts/RecoveryEmailRequestResponse.cs`

**Source:** [`src/NocIfc.Api/Contracts/RecoveryEmailRequestResponse.cs`](../../../../src/NocIfc.Api/Contracts/RecoveryEmailRequestResponse.cs)

## Review-queue projection

`RecoveryEmailRequestResponse` maps the pending request ID, user ID/username/name/account type, current email, proposed email, and request time. It is returned only from the administrator-reviewed email-change queue. Verification token hash and raw capability are excluded; the raw link is sent out-of-band after approval. Explicit JSON names are snake_case. See [`RecoveryEmailAdminController`](../Controllers/RecoveryEmailAdminController.md).
