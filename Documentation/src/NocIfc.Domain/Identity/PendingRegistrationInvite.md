# `PendingRegistrationInvite`

**Source:** [`src/NocIfc.Domain/Identity/PendingRegistrationInvite.cs`](../../../../src/NocIfc.Domain/Identity/PendingRegistrationInvite.cs)

## Purpose

Represents an invitation in the administrator-facing pending-invitation list.

## Contract

The record includes invite ID, username, email, role, creation/expiry times, creator, and nullable revocation time. It does not expose the one-time token; the API creates links from a separately generated capability token.
