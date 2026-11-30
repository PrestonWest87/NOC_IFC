# `IPasswordVerifier`

**Source:** [`src/NocIfc.Application/Abstractions/Identity/IPasswordVerifier.cs`](../../../../../src/NocIfc.Application/Abstractions/Identity/IPasswordVerifier.cs)

## Purpose

Separates password verification from authentication and account-recovery use cases.

## Contract

`Verify(password, passwordHash)` returns whether the supplied password matches the stored encoded hash. Implementations must treat malformed hashes as a failed verification, not expose parser details to callers. The active implementation is `BCryptPasswordVerifier`.
