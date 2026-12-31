# `BrandingSettingsCommands`

**Source:** [`src/NocIfc.Application/Features/Settings/BrandingSettingsCommands.cs`](../../../../../src/NocIfc.Application/Features/Settings/BrandingSettingsCommands.cs)

## Purpose and defaults

Defines the persisted `BrandingSettings` contract and defaults for dark-/light-background logos, the favicon, shell labels/icons, organization/application names, colors, and PDF masthead/footer. `GetAsync` merges stored data with current catalog defaults; old single-logo data fills both background variants, and invalid older image/color/icon/text values safely fall back or are omitted.

## Save validation

`SaveAsync` normalizes values before calling [`IApplicationBrandingStore`](../../Abstractions/Settings/IApplicationBrandingStore.md). It applies these rules:

- Organization and application names are required and limited to 120 and 60 characters.
- Department and module labels are required, use catalog keys, and are limited to 80 characters each.
- Icon IDs must be in the catalog. Colors must use six-digit hex values.
- Optional PDF classification and footer text are limited to 64 and 500 characters.
- Each logo or favicon must use PNG, JPEG, WebP, or SVG and decode to no more than 512 KiB. The command checks raster signatures. It parses SVG with DTD/entity resolution disabled and rejects scripts, event handlers, foreign content, and external resource references.
- Required text cannot contain control characters. Optional footer text may contain line breaks and tabs.

The command has no authorization or HTTP behavior; [`BrandingController`](../../../NocIfc.Api/Controllers/BrandingController.md) enforces the page, tab, and action grants.
