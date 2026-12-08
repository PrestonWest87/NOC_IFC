# `NocIfc.Api/Contracts/ResourceContracts.cs`

**Source:** [`src/NocIfc.Api/Contracts/ResourceContracts.cs`](../../../../src/NocIfc.Api/Contracts/ResourceContracts.cs)

## Requests

`EquipmentRequest` (`name`, `category`, `status`, `status_description`, `location_kind`, `site_id`, `tech_id`, `offsite_custodian`, `is_permanent`), `PersonnelRequest` (`name`, `email`, `phone`, `status`, `site_kind`, `site_id`), `ResourceCsvImportRequest` (`csv_text`), `EquipmentAssignmentRequest` (`status`, `status_description`, `location_kind`, `site_id`, `tech_id`, `offsite_custodian`), `PersonnelAssignmentRequest` (`status`, `site_kind`, `site_id`), and `HomeBaseRequest` (`site_id`, nullable) reject unknown JSON members. All validation happens in [`ResourceCommands`](../../NocIfc.Application/Features/Resources/ResourceCommands.md).

## Responses

Responses take the current `HomeBase`, because `CAMPUS` means the home base.

- `EquipmentResponse` carries `is_permanent` and nests `location` (`EquipmentLocationResponse`): `kind`, a display `label`, `site_kind`/`site_id`/`site_name`, `tech_id`/`tech_name`, and `offsite_custodian`. `CAMPUS` resolves to the home base name and site ID (null for LR Campus). For a `TECH` location the site fields describe the tech's current site. A permanent install's label reads `<site> (permanently installed)`.
- `PersonnelResponse` returns the home base name and site ID for `CAMPUS`, and the monitored site for `SITE`.
- `PersonnelResponse` carries `email` and `phone` (either may be null).
- `ResourceImportResponse` is `{imported_rows, added, updated}`.
- `HomeBaseResponse` is `{site_id, name}`.
- `ResourceSiteResponse.From(ResourceSiteEntry)` is `{id, name, lat, lon, loc_type, status, effective_status, status_updated_at, status_updated_by}`. `status` is the manually saved `DOWN`, `GOOD`, or `DEGRADED`; `effective_status` is the equipment-derived status used by the board and readiness view. It carries no AIOps data.
- `EquipmentCategoryResponse` is `{key, label, sort_order, item_count}`; `EquipmentCategoryRequest` is `{label}`.
- `ResourceSiteStatusRequest` is `{status}` for `PUT /sites/{id}/status`; unknown members are rejected.

Timestamps serialize as UTC ISO-8601 with `Z`. See [Resource Allocation API](../../../API.md).
