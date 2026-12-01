# `RecoveryEmailRequestInfo`

**Source:** [`src/NocIfc.Domain/Identity/RecoveryEmailRequestInfo.cs`](../../../../src/NocIfc.Domain/Identity/RecoveryEmailRequestInfo.cs)

## Purpose

Represents a pending recovery-email review and the results of review or mailbox verification.

## Contract

The review row includes request/user IDs, username/name, account type, current and requested addresses, and request time. `RecoveryEmailDecisionResult` returns the decision status and notification identity. `RecoveryEmailVerification` is the verified username/email pair returned after a valid one-time link is consumed.
