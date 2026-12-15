# `CapabilityTokenHash`

**Source:** [`src/NocIfc.Application/Features/Identity/CapabilityTokenHash.cs`](../../../../../src/NocIfc.Application/Features/Identity/CapabilityTokenHash.cs)

## Purpose

Creates and hashes one-time invitation, reset, and verification capabilities.

## Security contract

`CreateToken` uses 32 cryptographically random bytes and returns URL-safe Base64 without padding. `Sha256` hashes the presented token as UTF-8 and stores only lowercase hexadecimal SHA-256; callers send the raw token only in the one-time link and compare its hash in persistence.
