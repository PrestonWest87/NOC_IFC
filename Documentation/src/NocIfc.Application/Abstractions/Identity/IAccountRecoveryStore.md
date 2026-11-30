# `IAccountRecoveryStore`

**Source:** [`src/NocIfc.Application/Abstractions/Identity/IAccountRecoveryStore.cs`](../../../../../src/NocIfc.Application/Abstractions/Identity/IAccountRecoveryStore.cs)

## Purpose

Persistence port for the administrator-reviewed password-reset workflow.

## Contract

- Submission receives a normalized identifier, identifier hash, optional requester IP, and current time so rate limits and anti-enumeration decisions are atomic with request creation.
- Listing and review expose queue rows and record reviewer decision, reason, optional reset-token hash, and timestamp.
- `HasValidPasswordResetTokenAsync` checks a token hash before password hashing; `CompletePasswordResetAsync` consumes a valid token, updates the password hash, and invalidates account sessions transactionally.
- Raw reset tokens are generated/emailed by the application, never persisted by this interface.
