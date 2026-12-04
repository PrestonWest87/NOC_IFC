# `NocIfc.Api/Contracts/ResourceContracts.cs`

**Source:** [`src/NocIfc.Api/Contracts/ResourceContracts.cs`](../../../../src/NocIfc.Api/Contracts/ResourceContracts.cs)

## Requests

`EquipmentRequest` (`name`, `category`, `status`, `status_description`, `location_kind`, `site_id`, `tech_id`, `offsite_custodian`) and `PersonnelRequest` (`name`, `contact`, `status`, `site_kind`, `site_id`) reject unknown JSON members and map to the `ResourceCommands` input records. All validation happens in [`ResourceCommands`](../../NocIfc.Application/Features/Resources/ResourceCommands.md).

## Responses

- `EquipmentResponse` nests `location` (`EquipmentLocationResponse`): `kind`, a display `label`, `site_kind`/`site_id`/`site_name`, `tech_id`/`tech_name`, and `offsite_custodian`. For a `TECH` location the site fields describe the tech's current site. `CAMPUS` resolves to the home site name `LR Campus` (`EquipmentResponse.CampusName`).
- `PersonnelResponse` returns `site_name` as `LR Campus` for `CAMPUS` and the monitored site name for `SITE`.

Timestamps serialize as UTC ISO-8601 with `Z`. See [Resource Management API](../../../API.md).
