# `IPasswordHasher`

**Source:** [`src/NocIfc.Application/Abstractions/Identity/IPasswordHasher.cs`](../../../../../src/NocIfc.Application/Abstractions/Identity/IPasswordHasher.cs)

## Purpose

Provides one-way password hashing to registration, reset, and account-management use cases.

## Contract

`Hash(password)` returns an encoded salted password hash suitable for storage. Callers store only the returned hash; they must never store or log the raw password. The active implementation uses BCrypt with work factor 13, and BCrypt generates an independent salt for each hash.
