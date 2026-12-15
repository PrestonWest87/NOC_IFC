# `NocIfc.Infrastructure/Persistence/Sqlite/SqliteRecoveryEmailStore.cs`

**Source:** [`src/NocIfc.Infrastructure/Persistence/Sqlite/SqliteRecoveryEmailStore.cs`](../../../../../src/NocIfc.Infrastructure/Persistence/Sqlite/SqliteRecoveryEmailStore.cs)

## Port and tables

Implements `IRecoveryEmailStore` using `users`, `registration_invites`, `email_change_requests`, and `account_audit_events`. New email changes start in `pending_review`; approval creates a mailbox-verification capability, and successful verification updates the account's normalized email and `email_verified_at`.

## Submission invariants

`SubmitAsync` requires an active user, rejects their already verified address, an address used by another account, a live invitation using that address, any existing pending change for that user, or the same address pending verification elsewhere. Insert and audit are transactional. The store writes the requested email and its normalized form because the admin review queue must inspect the proposal.

## Review and verification

`ListPendingAsync` orders review requests oldest first. `ReviewAsync` rechecks a pending request and active account, prevents self-review, truncates decision reasons to 1,000 characters, and requires a reason for denial. Approval rechecks address uniqueness and requires a token hash; it stores a 24-hour expiry and moves the request to `pending_verification`. Denial updates reviewer/time/reason and audit atomically.

`VerifyAsync` validates hash/state/expiry and the active account, rechecks uniqueness, then either records `conflict` or updates the user's email and completes the request while clearing the verification hash. `ResendAsync` permits only an approved pending request, checks account status, and enforces a five-minute cooldown from the last review/send timestamp before replacing the hash and expiry. It returns the destination/username for a caller to send; the raw capability never enters storage.

The command layer performs address syntax validation, token generation/hashing, permissions, and outbound delivery. All request/review/verification persistence and audit changes are protected by SQLite transactions.
