# `SqliteMicrosoftSsoStore`

**Source:** [`src/NocIfc.Infrastructure/Persistence/Sqlite/SqliteMicrosoftSsoStore.cs`](../../../../../src/NocIfc.Infrastructure/Persistence/Sqlite/SqliteMicrosoftSsoStore.cs)

Implements [`IMicrosoftSsoStore`](../../../NocIfc.Application/Abstractions/Identity/IMicrosoftSsoStore.md) with parameterized SQLite commands and explicit transactions.

- `CreateFlowAsync` removes expired flows, checks whether the tenant/object identity is already linked, and stores the code hash, browser-binding hash, identity IDs, timestamps, and a zero failed-attempt count.
- `RedeemForSessionAsync` requires a matching unconsumed code and browser binding, an unexpired flow, an existing linked identity, and an active user. It consumes the flow, updates login activity, and inserts the hashed session token in one transaction.
- `LinkAndCreateSessionAsync` requires a valid attempt limit and local password hash. It checks the unconsumed flow and attempt count, verifies the active account and unchanged password hash, creates a one-to-one identity link, consumes the flow, inserts the session, and writes the account audit event atomically. Unique-link conflicts return `null`.
- `RecordFailedLinkAttemptAsync` increments only the matching live flow and marks it consumed when the attempt limit is reached.

The store never persists a raw handoff code, browser proof, or session token. Failed or stale preconditions return `null` without issuing a session. The table contract is in [Database Schema](../../../../reference/DATABASE_SCHEMA.md); flow orchestration is in [`MicrosoftSsoService`](../../../NocIfc.Application/Features/Identity/MicrosoftSsoService.md).
