# `NocIfc.Api/Contracts/BrandingSettingsContracts.cs`

**Source:** [`src/NocIfc.Api/Contracts/BrandingSettingsContracts.cs`](../../../../src/NocIfc.Api/Contracts/BrandingSettingsContracts.cs)

## JSON contract

`BrandingSettingsRequest` accepts only the documented snake_case properties; unknown members are rejected. Logo fields are `logo_dark_background_data_url` and `logo_light_background_data_url`; `favicon_data_url` supplies the browser-tab and shell home icon. `logo_data_url` remains a compatibility alias for the light-background logo. `ToSettings()` maps absent/null values to empty values, after which [`BrandingSettingsCommands`](../../NocIfc.Application/Features/Settings/BrandingSettingsCommands.md) applies required-field, key, color, and image validation.

`BrandingSettingsResponse` returns `organization_name`, `application_name`, all four logo/favicon data URL fields, `app_icon`, `primary_color`, `accent_color`, `department_names`, `module_labels`, `module_icons`, `pdf_classification_label`, and `pdf_footer`. Branding has no secret fields. See [`BrandingController`](../Controllers/BrandingController.md).
