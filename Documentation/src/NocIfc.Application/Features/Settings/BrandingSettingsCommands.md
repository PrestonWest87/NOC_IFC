# `BrandingSettingsCommands`

**Source:** [`src/NocIfc.Application/Features/Settings/BrandingSettingsCommands.cs`](../../../../../src/NocIfc.Application/Features/Settings/BrandingSettingsCommands.cs)

## Purpose and defaults

Defines the persisted `BrandingSettings` contract and defaults for dark-/light-background logos, the favicon, shell labels/icons, organization/application names, colors, and PDF masthead/footer. `GetAsync` merges stored data with current catalog defaults; old single-logo data fills both background variants, and invalid older image/color/icon/text values safely fall back or are omitted.

## Save validation

`SaveAsync` normalizes before calling [`IApplicationBrandingStore`](../../Abstractions/Settings/IApplicationBrandingStore.md). Organization and application names are required (120/60 characters); department/module labels are catalog-keyed and required (80 characters each). Only cataloged icon IDs and six-digit hex colors are accepted. Optional PDF classification/footer are capped at 64/500 characters. Each logo/favicon must use PNG/JPEG/WebP/SVG and decode to at most 512 KiB; raster signatures are checked and SVG is parsed with DTD/entity resolution disabled and an allowlist that rejects scripts, event handlers, foreign content, and external resource references. Required text rejects control characters; optional footer text permits line breaks and tabs.

The command has no authorization or HTTP behavior; [`BrandingController`](../../../NocIfc.Api/Controllers/BrandingController.md) enforces the page, tab, and action grants.
