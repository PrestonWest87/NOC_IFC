# `AccountRecoveryCommands`

**Source:** [`src/NocIfc.Application/Features/Identity/AccountRecoveryCommands.cs`](../../../../../src/NocIfc.Application/Features/Identity/AccountRecoveryCommands.cs)

## Purpose

Orchestrates anti-enumerating password-reset request, reviewer approval, and one-time reset completion.

## Flow and security data

- Submission lowercases the identifier, validates the requester IP, hashes the identifier, and delegates per-IP/per-identifier rate checks to `IAccountRecoveryStore`. It notifies only eligible verified reviewers after a matched account request.
- Approval creates a capability token, stores only its SHA-256 hash, and returns the raw token for email delivery.
- Completion requires a 12-character minimum, verifies the token before BCrypt hashing, then asks the store to atomically consume the token, update the password, and revoke sessions.

Public controller responses remain generic; this service returns no account details for unmatched or rate-limited requests.
