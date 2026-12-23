# `BrandingSettingsCommands`

**Source:** [`src/NocIfc.Application/Features/Settings/BrandingSettingsCommands.cs`](../../../../../src/NocIfc.Application/Features/Settings/BrandingSettingsCommands.cs)

## Purpose and defaults

Defines the persisted `BrandingSettings` contract and defaults for the application mark, shell labels/icons, organization/application names, colors, and PDF masthead/footer. `GetAsync` merges stored data with current catalog defaults; invalid older logo/color/icon/text values safely fall back or are omitted.

## Save validation

`SaveAsync` normalizes before calling [`IApplicationBrandingStore`](../../Abstractions/Settings/IApplicationBrandingStore.md). Organization and application names are required (120/60 characters); department/module labels are catalog-keyed and required (80 characters each). Only cataloged icon IDs and six-digit hex colors are accepted. Optional PDF classification/footer are capped at 64/500 characters. Logo data must use PNG/JPEG/WebP, decode to at most 512 KiB, and match the declared format's file signature. Required text rejects control characters; optional footer text permits line breaks and tabs.

The command has no authorization or HTTP behavior; [`BrandingController`](../../../NocIfc.Api/Controllers/BrandingController.md) enforces the page, tab, and action grants.
