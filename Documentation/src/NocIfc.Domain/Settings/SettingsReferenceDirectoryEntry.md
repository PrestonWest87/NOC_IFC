# `SettingsReferenceDirectoryEntry`

**Source:** [`src/NocIfc.Domain/Settings/SettingsReferenceDirectoryEntry.cs`](../../../../src/NocIfc.Domain/Settings/SettingsReferenceDirectoryEntry.cs)

## Purpose

Defines stored rows and replacement values for Fiber, ONPAGE, and Network Order/Circuit reference directories.

## Contract

- Fiber contact rows/values carry contact name, company, email, optional phone, and display order/ID.
- ONPAGE contact rows/values carry department, email, and display order/ID.
- Network Order/Circuit rows/values carry A/Z locations, circuit/network-order ID, company, associated IDs, and display order/ID.
- Entry types include persistence IDs and sort order; `Value` types are write inputs and omit generated IDs.
