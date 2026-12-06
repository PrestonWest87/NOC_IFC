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
- `ResourceSiteResponse.From(AiopsBoardSnapshot)` keeps named sites whose location type contains "fiber" (`IsFiberSite`, case-insensitive) and maps each to `{id, name, lat, lon, loc_type, status, alert_count, under_maintenance}`. `status` mirrors the AIOps Active Board map: `up` when the active-issue count (falling back to mapped alerts) is zero, then `ticketed` when every mapped alert has a field ticket sent, `needs_response` when any is flagged for field response, otherwise `down`.

Timestamps serialize as UTC ISO-8601 with `Z`. See [Resource Allocation API](../../../API.md).
