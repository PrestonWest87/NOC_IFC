# `NocIfc.Application/Abstractions/Resources/IResourceStore.cs`

**Source:** [`src/NocIfc.Application/Abstractions/Resources/IResourceStore.cs`](../../../../../src/NocIfc.Application/Abstractions/Resources/IResourceStore.cs)

## Contract

The persistence port for Resource Management, implemented by [`SqliteResourceStore`](../../../NocIfc.Infrastructure/Persistence/Sqlite/SqliteResourceStore.md).

- `Get*Async` returns every row with names resolved: site names, and for equipment held by a tech, the tech's current site.
- `Create*Async` and `Update*Async` take already-validated values and the acting `AuthenticatedUser`. They stamp `updated_at`/`updated_by` and return the stored entry. `Update*Async` returns `null` for an unknown ID.
- `ExpireOffDutyPersonnelAsync` returns due `OFF_DUTY` technicians to `AVAILABLE`, clears their scheduled end, and writes a system audit event in the same transaction.
- `Delete*Async` returns `false` for an unknown ID. `DeletePersonnelAsync` first returns the tech's equipment to the home base.
- `GetFiberSitesAsync` returns fiber sites with the operator's status and comment (`GOOD` when unset) and the status their equipment implies, derived on read. `SetSiteStatusAsync` sets the operator's status and comment and returns the site, or `null` for an unknown site.
- `GetEquipmentCategoriesAsync`, `CreateEquipmentCategoryAsync`, `RenameEquipmentCategoryAsync`, and `DeleteEquipmentCategoryAsync` manage equipment types; a duplicate key or label, or deleting a type in use, throws `ArgumentException`.
- `GetReadinessBriefAsync`/`SaveReadinessBriefAsync` read and replace the latest readiness brief.
- `GetHomeBaseAsync`/`SetHomeBaseAsync` read and set the home base (the monitored site that the `CAMPUS` kind stands for; `null` means LR Campus).
- Every write records an audit event with before/after values in the same transaction. Writes throw `ArgumentException` when a referenced site or tech does not exist.
