# `NocIfc.Api/Contracts/PasswordResetRequestResponse.cs`

**Source:** [`src/NocIfc.Api/Contracts/PasswordResetRequestResponse.cs`](../../../../src/NocIfc.Api/Contracts/PasswordResetRequestResponse.cs)

## Review-queue projection

`PasswordResetRequestResponse` exposes request/user IDs, username, optional name/email, email verification state, account type, and request time to permitted reviewers. It does not expose identifier hashes, requester IP, reset tokens, token hashes, or password data. The static mapper copies fields from `PasswordResetRequestInfo`; authorization and eligibility are enforced by `AccountRecoveryController` and the command. See [recovery-review API](../../../reference/API.md).
