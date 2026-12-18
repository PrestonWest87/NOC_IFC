# `RoleDefinition`

**Source:** [`src/NocIfc.Domain/Identity/RoleDefinition.cs`](../../../../src/NocIfc.Domain/Identity/RoleDefinition.cs)

## Purpose

Represents one role and its persisted page, action/tab, and site-type grants.

## Contract

`AllowedPages`, `AllowedActions`, and `AllowedSiteTypes` are explicit grant lists. The application validates grant keys against `contracts/permission_catalog.json` and applies delegation rules before persistence; this record itself does not authorize requests.
