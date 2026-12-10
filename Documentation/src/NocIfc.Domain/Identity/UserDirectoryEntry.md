# `UserDirectoryEntry`

**Source:** [`src/NocIfc.Domain/Identity/UserDirectoryEntry.cs`](../../../../src/NocIfc.Domain/Identity/UserDirectoryEntry.cs)

## Purpose

Carries the sanitized fields needed by the Users & Roles directory.

## Contract

The entry includes profile/contact data, account type and assigned role names (`Roles`), active state, recovery-email state, creation/login/activity timestamps, and whether an invitation is pending. It deliberately omits password hashes, session tokens, and capability tokens.
