# `IRecoveryEmailStore`

**Source:** [`src/NocIfc.Application/Abstractions/Identity/IRecoveryEmailStore.cs`](../../../../../src/NocIfc.Application/Abstractions/Identity/IRecoveryEmailStore.cs)

## Purpose

Persistence port for user-requested recovery-email changes. `RecoveryEmailCommands` owns input checks and token generation; the SQLite implementation owns transactional state changes.

## Contract

- `SubmitAsync` records a requested and normalized address for one user.
- `ListPendingAsync` returns requests awaiting review.
- `ReviewAsync` records reviewer, approval/denial, reason, optional verification-token hash, and decision time.
- `VerifyAsync` consumes/validates the token hash at the supplied time.
- `ResendAsync` issues a replacement token hash with explicit expiry and returns the mailbox-verification identity.

All operations are cancellable; raw verification tokens are not passed to this store.
