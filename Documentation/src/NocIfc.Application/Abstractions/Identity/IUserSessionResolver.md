# `IUserSessionResolver`

**Source:** [`src/NocIfc.Application/Abstractions/Identity/IUserSessionResolver.cs`](../../../../../src/NocIfc.Application/Abstractions/Identity/IUserSessionResolver.cs)

## Purpose

Resolves a presented session token to an authenticated user for HTTP middleware and WebSocket revalidation.

## Contract

`ResolveAsync` returns a user with current grants or `null` when the token is empty, unknown, or belongs to an inactive account. Token extraction and request/connection authorization are handled by API adapters; this port does not issue tokens.
