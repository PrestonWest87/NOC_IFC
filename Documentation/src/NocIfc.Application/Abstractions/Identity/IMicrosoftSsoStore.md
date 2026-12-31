# `IMicrosoftSsoStore`

**Source:** [`src/NocIfc.Application/Abstractions/Identity/IMicrosoftSsoStore.cs`](../../../../../src/NocIfc.Application/Abstractions/Identity/IMicrosoftSsoStore.cs)

Persistence port for one-time Microsoft sign-in flows and linked identities.

- `CreateFlowAsync` stores hashes of the handoff code and browser-binding proof with the Entra tenant/object IDs and expiry. It reports whether the identity still needs an explicit link.
- `RedeemForSessionAsync` consumes a live, unused, browser-bound flow for an active linked user and creates a database-backed session in one transaction.
- `LinkAndCreateSessionAsync` checks the current active account and password hash, links the identity if neither side is already linked, consumes the flow, creates a session, and records the link audit event atomically.
- `RecordFailedLinkAttemptAsync` increments attempts only for the matching live flow and consumes it when the configured attempt limit is reached.

Invalid, expired, reused, misbound, or conflicting flows return `null` or make no change. The current provider is [`SqliteMicrosoftSsoStore`](../../../NocIfc.Infrastructure/Persistence/Sqlite/SqliteMicrosoftSsoStore.md); application orchestration is in [`MicrosoftSsoService`](../../Features/Identity/MicrosoftSsoService.md).
