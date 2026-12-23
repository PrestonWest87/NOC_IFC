# `NocIfc.Api/Contracts/BrandingSettingsContracts.cs`

**Source:** [`src/NocIfc.Api/Contracts/BrandingSettingsContracts.cs`](../../../../src/NocIfc.Api/Contracts/BrandingSettingsContracts.cs)

## JSON contract

`BrandingSettingsRequest` accepts only the documented snake_case properties; unknown members are rejected. `ToSettings()` maps absent/null values to empty values, after which [`BrandingSettingsCommands`](../../NocIfc.Application/Features/Settings/BrandingSettingsCommands.md) applies required-field, key, color, and logo validation.

`BrandingSettingsResponse` returns `organization_name`, `application_name`, `logo_data_url`, `app_icon`, `primary_color`, `accent_color`, `department_names`, `module_labels`, `module_icons`, `pdf_classification_label`, and `pdf_footer`. Branding has no secret fields. See [`BrandingController`](../Controllers/BrandingController.md).
