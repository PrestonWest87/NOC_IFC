# `NocIfc.Api/Contracts/ResourceContracts.cs`

**Source:** [`src/NocIfc.Api/Contracts/ResourceContracts.cs`](../../../../src/NocIfc.Api/Contracts/ResourceContracts.cs)

## Requests

These request contracts reject unknown JSON members:

- `EquipmentRequest`: `name`, `category`, `status`, `status_description`, `location_kind`, `site_id`, `tech_id`, `offsite_custodian`, `is_permanent`.
- `PersonnelRequest`: `name`, `email`, `phone`, `status`, `site_kind`, `site_id`, `off_duty_until`.
- `ResourceCsvImportRequest`: `csv_text`.
- `EquipmentAssignmentRequest`: `status`, `status_description`, `location_kind`, `site_id`, `tech_id`, `offsite_custodian`.
- `PersonnelAssignmentRequest`: `status`, `site_kind`, `site_id`, `off_duty_until`.
- `HomeBaseRequest`: nullable `site_id`.

[`ResourceCommands`](../../NocIfc.Application/Features/Resources/ResourceCommands.md) performs validation.

## Responses

Responses take the current `HomeBase`, because `CAMPUS` means the home base.

- `EquipmentResponse` carries `is_permanent` and nests `location` (`EquipmentLocationResponse`): `kind`, a display `label`, `site_kind`/`site_id`/`site_name`, `tech_id`/`tech_name`, and `offsite_custodian`. `CAMPUS` resolves to the home base name and site ID (null for LR Campus). For a `TECH` location the site fields describe the tech's current location, including `REMOTE` (`site_id: null`, `site_name: "Remote"`). A permanent install's label reads `<site> (permanently installed)`.
- `PersonnelResponse` returns the home base name and site ID for `CAMPUS`, the monitored site for `SITE`, and `site_id: null` with `site_name: "Remote"` for `REMOTE`. `REMOTE` is a logical personnel location, not a monitored facility. `off_duty_until` is null or an America/Chicago wall time without an offset; it is converted to/from the UTC instant stored in SQLite.
- `PersonnelResponse` carries `email` and `phone` (either may be null).
- `ResourceImportResponse` is `{imported_rows, added, updated}`.
- `HomeBaseResponse` is `{site_id, name}`.
- `ResourceSiteResponse.From(ResourceSiteEntry)` is `{id, name, lat, lon, loc_type, status, manual_status, equipment_status, status_note, status_updated_at, status_updated_by}`. `status` is the more severe of `manual_status` (the operator's, `GOOD` when none) and `equipment_status` (derived from the equipment there); `status_note` and `status_updated_*` describe the operator's last change. It carries no AIOps data.
- `ResourceReadinessResponse` is `{deployable, site, equipment, personnel, sites, installed}`, each `{points, total, percent}` (`ReadinessScoreResponse`).
- `ResourceRulesResponse.Current` serves `ResourceRules`: `site_statuses`, `status_locations`, `install_statuses`, `movable_scores`, `install_scores`, `personnel_scores`, `site_scores`, `degrading_movable_statuses`, `degrading_install_statuses`, and `max_site_note_length`.
- `EquipmentCategoryResponse` is `{key, label, sort_order, item_count}`; `EquipmentCategoryRequest` is `{label}`.
- `ResourceSiteStatusRequest` is `{status, note}` for `PUT /sites/{id}/status` (`note` optional); unknown members are rejected.

Other timestamps serialize as UTC ISO-8601 with `Z`. See [Resource Allocation API](../../../reference/API.md).
