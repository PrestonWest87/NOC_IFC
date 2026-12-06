# `NocIfc.Application/Features/Resources/ResourceCommands.cs`

**Source:** [`src/NocIfc.Application/Features/Resources/ResourceCommands.cs`](../../../../../src/NocIfc.Application/Features/Resources/ResourceCommands.cs)

## Purpose

Use cases for the Resource Allocation page: list, create, update, and delete equipment and field technicians, apply allocation assignments, and read or set the home base. Authorization belongs to the caller ([`ResourcesController`](../../../NocIfc.Api/Controllers/ResourcesController.md)): reads need the `Resource Allocation` page grant, record edits `Action: Manage Resources`, assignments `Action: Allocate Resources` or `Action: Manage Resources`, and the home base an administrator.

## Validation and rules

`NormalizeEquipment` and `NormalizePersonnel` are static and pure. They throw `ArgumentException` (422) with the field name.

- `name` (≤ 128) and `status_description` (≤ 4,000) are required and trimmed. Personnel `contact` (≤ 255) is required.
- Category, status, and kind values are matched case-insensitively and stored upper case: categories `MOBILE_GENERATOR`, `STATIC_GENERATOR`, `REPLACEMENT_EQUIPMENT`; equipment statuses `READY`, `NOT_READY`, `DEPLOYED`, `MAINTENANCE`; personnel statuses `AVAILABLE`, `ON_SITE`, `EN_ROUTE`, `RETURNING`, `OFF_DUTY`.
- An equipment location kind defaults to `CAMPUS` (the home base). `SITE` requires `site_id`, `TECH` requires `tech_id`, and `OFFSITE` requires `offsite_custodian` (≤ 255). Fields for other kinds are dropped, so a form can switch kinds without clearing stale values.
- `is_permanent` (permanently installed) requires `SITE`.
- `READY` and `NOT_READY` are allowed at any location. `DEPLOYED` requires `SITE` or `TECH`. `MAINTENANCE` requires `CAMPUS` or `OFFSITE`, or equipment permanently installed at its site (serviced in place).
- A personnel site kind defaults to `CAMPUS`; `SITE` requires `site_id`.
- `SetHomeBaseAsync` takes a positive site ID, or `null` for LR Campus.
- `AssignEquipmentAsync` and `AssignPersonnelAsync` change only status and location: they load the current record (404 if missing), keep its name/category/contact, and run the normal update validation. `is_permanent` survives only when the equipment stays at the same site.

Whether a referenced site or tech exists is checked by the store inside its write transaction. The SQLite CHECK constraints repeat these rules as a backstop.

## Errors

Update/delete of an unknown ID throws `KeyNotFoundException` (404). Deletes never fail because of references: the store returns stranded equipment and techs to the home base.

Tests: `ResourceCommandsTests`, `SqliteResourceStoreTests`.
