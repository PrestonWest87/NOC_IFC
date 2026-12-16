# `UserAdminTarget`

**Source:** [`src/NocIfc.Domain/Identity/UserAdminTarget.cs`](../../../../src/NocIfc.Domain/Identity/UserAdminTarget.cs)

## Purpose

Provides the minimal target-account identity and recovery facts used by administrator commands.

## Contract

The record contains ID, username, assigned role names (`Roles`), account type, optional email, and whether that email is verified. Commands use it to enforce manageable-target and recovery rules before changing an account.
