# `PasswordResetRequestInfo`

**Source:** [`src/NocIfc.Domain/Identity/PasswordResetRequestInfo.cs`](../../../../src/NocIfc.Domain/Identity/PasswordResetRequestInfo.cs)

## Purpose

Carries the administrator review queue row for a password-reset request, plus the small submission and decision results used by the application layer.

## Contract

`PasswordResetRequestInfo` includes request/user identity, optional name/email, email-verification state, account type, and request time. `PasswordResetSubmission` returns rate-limit state and optional request/user IDs; `PasswordResetDecisionResult` returns decision status and the username/email needed by the notification flow. Raw reset tokens are not stored in these records.
