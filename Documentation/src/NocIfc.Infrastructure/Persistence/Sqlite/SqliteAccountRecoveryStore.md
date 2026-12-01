# `NocIfc.Infrastructure/Persistence/Sqlite/SqliteAccountRecoveryStore.cs`

**Source:** [`src/NocIfc.Infrastructure/Persistence/Sqlite/SqliteAccountRecoveryStore.cs`](../../../../../src/NocIfc.Infrastructure/Persistence/Sqlite/SqliteAccountRecoveryStore.cs)

## Recovery workflow persistence

Implements `IAccountRecoveryStore` for `password_reset_requests`, `password_reset_tokens`, `users`, `user_sessions`, and `account_audit_events`. Every mutating path uses one SQLite transaction so a review decision, credential update, token consumption, session invalidation, and audit event cannot be partially committed.

### Request submission

`SubmitPasswordResetRequestAsync` counts requests from the source IP (maximum 10/hour when an IP is available) and normalized-identifier hash (maximum 5/hour). Limited requests return a throttled outcome without exposing account existence. Unknown identifiers are recorded as `unmatched`; active matching individual/display accounts create or reuse a `pending_review` request opened within 30 minutes. The identifier itself is not stored in the request row, only its hash. User/role policy and public generic responses are handled by `AccountRecoveryCommands`/the API.

### Review and capability creation

`ListPasswordResetRequestsAsync` returns pending requests with account metadata, not request identifiers or secrets. `ReviewPasswordResetRequestAsync` requires an active target, prevents self-approval, truncates the reviewer reason to 1,000 characters, and requires a reason on denial. Approval is rejected for disabled, display, or email-less/unverified accounts. It stores only the token hash with a 60-minute expiry, marks the request approved, and records the reviewer/audit event transactionally. Denial updates state and audit in the same transaction.

### Completion

`HasValidPasswordResetTokenAsync` checks unused, unexpired hash and active account. `CompletePasswordResetAsync` repeats those checks under a write transaction, updates password hash, clears the legacy token, deletes all database-backed sessions, consumes every unused reset token for the account, completes the originating request, and audits completion. Any failed lookup returns false without changes.

Timestamp format is invariant microsecond precision. Email sending, capability generation/hashing, request-IP normalization, request-rate window ownership, and authorization remain outside this store.
