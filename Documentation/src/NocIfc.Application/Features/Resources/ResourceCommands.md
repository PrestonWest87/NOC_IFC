# `NocIfc.Application/Features/Resources/ResourceCommands.cs`

**Source:** [`src/NocIfc.Application/Features/Resources/ResourceCommands.cs`](../../../../../src/NocIfc.Application/Features/Resources/ResourceCommands.cs)

## Purpose

Use cases for the Resource Allocation page: list, create, update, and delete equipment and field technicians, apply allocation assignments, and read or set the home base. Authorization belongs to the caller ([`ResourcesController`](../../../NocIfc.Api/Controllers/ResourcesController.md)): reads need the `Resource Allocation` page grant, record edits `resources.manage`, assignments `resources.allocate` or `resources.manage`, and the home base an administrator.

## Validation and rules

`NormalizeEquipment` and `NormalizePersonnel` are static and pure. They throw `ArgumentException` (422) with the field name.

- `name` (≤ 128) is required and trimmed. `status_description` (≤ 4,000) is required for every status except `READY`, where a blank reason is stored as `""` (the column is `NOT NULL`). Personnel `email` and `phone` are optional, but at least one is required; each is validated by [`SiteContactRules`](../Settings/SiteContactRules.md) (single address; phone digits/separators/extension) and blank becomes null.
- Category, status, and kind values are matched case-insensitively and stored upper case: the category is an equipment-type key (required, at most 32 characters; the store rejects a key not in `equipment_categories`); equipment and personnel statuses are those in [`ResourceRules`](../../../NocIfc.Domain/Resources/ResourceEntries.md#resourcerules).
- An equipment location kind defaults to `CAMPUS` (the home base). `SITE` requires `site_id`, `TECH` requires `tech_id`, and `OFFSITE` requires `offsite_custodian` (≤ 255). Fields for other kinds are dropped, so a form can switch kinds without clearing stale values.
- `is_permanent` (permanently installed) requires `SITE`.
- The status must be allowed at the location by `ResourceRules.StatusAllowed`: movable equipment by `StatusLocations`, a permanent install (serviced in place) by `InstallStatuses`. The 422 message lists the allowed location kinds, for example `MAINTENANCE equipment must be at CAMPUS or OFFSITE, or permanently installed at its SITE.`
- A personnel site kind defaults to `CAMPUS`; `SITE` requires `site_id`, while `REMOTE` is a logical location outside the home base and monitored sites and has no site ID. Location does not restrict status, so a `REMOTE` tech may remain `AVAILABLE`.
- A personnel `off_duty_until` is optional, allowed only for `OFF_DUTY`, must have minute precision, and is supplied as a future America/Chicago wall time without an offset. Spring-forward gaps are rejected; fall-back overlaps use the earlier daylight-time occurrence. The value is stored as UTC. `AssignPersonnelAsync` can set an end time and preserves an existing end when an OFF_DUTY assignment omits it; changing away from OFF_DUTY clears it.
- `SetHomeBaseAsync` takes a positive site ID, or `null` for LR Campus.
- `GetSitesAsync` returns the fiber sites from the store, limited to the user's allowed site types unless they are an administrator. Each site's status is the more severe of the operator's status and the status its equipment implies (see `ResourceRules`). `SetSiteStatusAsync` accepts `DOWN`, `GOOD`, or `DEGRADED` (any case) and an optional comment (trimmed, at most `MaxSiteNoteLength` = 500 characters, blank = none), saves both as the operator's status, and throws `KeyNotFoundException` for a site outside that scope. `GOOD` clears the operator's status; equipment changes never do. Status never comes from AIOps.
- `GetReadinessAsync` builds [`ResourceReadiness`](ResourceReadiness.md) over all equipment and techs and the sites the user may see, for the board.
- Equipment types: `CreateEquipmentCategoryAsync` takes a label (required, at most 64 characters) and derives the key with `CategoryKey`: upper case, every run of characters other than A–Z and 0–9 becomes `_`, trimmed, at most 32 characters. `RenameEquipmentCategoryAsync` changes only the label. `DeleteEquipmentCategoryAsync` throws `KeyNotFoundException` for an unknown key; the store refuses a type in use.
- `AssignEquipmentAsync` and `AssignPersonnelAsync` change only status and location: they load the current record (404 if missing), keep its name/category/email/phone, and run the normal update validation. `is_permanent` survives only when the equipment stays at the same site.

## CSV import

`ImportEquipmentAsync` and `ImportPersonnelAsync` read CSV text with [`CsvRecordParser.ReadTable`](../Settings/CsvRecordParser.md) (columns `EquipmentCsvColumns` / `PersonnelCsvColumns`, at most 1,000 data rows). `off_duty_until` is a Central local ISO date/time; an empty supplied value clears the expiry, while omitting that column preserves an existing end for an OFF_DUTY update. Each row is normalized with the rules above. `site` and `tech` names are resolved to IDs (blank or `CAMPUS` site = home base; an unknown name, or a tech name shared by several techs, is an error). Personnel CSV accepts optional `site_kind`; when present it may be `CAMPUS`, `SITE`, or `REMOTE`, and `REMOTE` requires a blank `site`. When omitted, the legacy site column infers `CAMPUS` for blank/`CAMPUS` and `SITE` for a named location. The target record is the row's `id`, else a unique case-insensitive name match, else a new record. Each record may appear once per file. A leading apostrophe before `=`, `+`, `-`, or `@` (from the Admin formula-safe export) is removed. All rows are validated before the first write, so a bad row writes nothing; rows are then written one store call (one transaction) each. Nothing is deleted. Returns `ResourceImportResult(ImportedRows, Added, Updated)`.

Whether a referenced site or tech exists is checked by the store inside its write transaction. The SQLite CHECK constraints repeat these rules as a backstop.

## Errors

`ExpireOffDutyPersonnelAsync(nowUtc, …)` delegates to the store to atomically return due technicians to `AVAILABLE`; scheduled execution runs once per minute and at Worker startup. Update/delete of an unknown ID throws `KeyNotFoundException` (404). Deletes never fail because of references: the store returns stranded equipment and techs to the home base.

Tests: `ResourceCommandsTests`, `SqliteResourceStoreTests`.
