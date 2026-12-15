# `RegistrationInviteInfo`

**Source:** [`src/NocIfc.Domain/Identity/RegistrationInviteInfo.cs`](../../../../src/NocIfc.Domain/Identity/RegistrationInviteInfo.cs)

## Purpose

Contains the invitation facts required to validate and complete a single-use registration.

## Contract

The store returns username, role, email, and expiry time after looking up a hash of the raw invitation token. The raw token is never part of this record.
