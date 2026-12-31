# `NocIfc.Infrastructure/Security/BCryptPasswordVerifier.cs`

**Source:** [`src/NocIfc.Infrastructure/Security/BCryptPasswordVerifier.cs`](../../../../src/NocIfc.Infrastructure/Security/BCryptPasswordVerifier.cs)

## Types

- `BCryptPasswordVerifier` implements the `IPasswordVerifier` port used during authentication.
- `BCryptPasswordHasher` implements `IPasswordHasher` for new or changed password hashes.

## Behavior

`Verify` delegates to BCrypt.Net and returns false for malformed hashes that raise `ArgumentException` or `SaltParseException`; malformed stored data does not crash the login flow. Other exceptions are not swallowed. `Hash` creates a BCrypt hash with work factor 13. BCrypt generates and embeds a random salt in each hash; the verifier uses the per-hash parameters so compatible historical BCrypt hashes can still be checked.

Minimum password length, request rate limiting, session revocation, and password-change authorization are application/API responsibilities, not enforced in this adapter. See [`AuthenticationService`](../../NocIfc.Application/Features/Identity/AuthenticationService.md) and [authentication API contracts](../../../reference/API.md).
