# `PermissionCatalog`

**Source:** [`src/NocIfc.Application/Features/Identity/PermissionCatalog.cs`](../../../../../src/NocIfc.Application/Features/Identity/PermissionCatalog.cs)

## Purpose

Loads the embedded `contracts/permission_catalog.json` and exposes permission IDs, labels, and page/tab relationships to authorization, role validation, and audit validation.

## Behavior

The document loads from the Application assembly resource at first use; a missing resource fails fast. Every entry has an `id` (stored and checked) and a `key` (display label).

- `AllIds`, `PageIds`, `ContainsId`, `IsPage`, `KindFor` (`page`, `tab`, `action`), `LabelFor` (falls back to the ID).
- `PageIdForLabel` and `RouteForPage(pageId)` validate audit page-view records, which keep page labels.
- `HasTabGrants(pageId)` and `ContainsTabForPage(pageId, tabId)` relate tabs to pages.
- `RestrictedTabPermission(pageId, tabValue)` returns the area permission for UI tabs outside the catalog (Operational Email templates/signatures → `email.templates.manage`; Administration resources → `resources.settings.manage`).
- `ExpandAdministrator(siteTypes)` builds the `EffectiveAccess` for `system.admin` holders: every catalog ID plus the given site types.

The Fiber Incident Console uses stable IDs `page.fiber-incidents`, `fiber.incidents.create`, `fiber.incidents.manage`, `fiber.incidents.communications.send`, and `fiber.incidents.close`, all in the `fiber` delegation area. These grants are not unioned into existing analyst/custom-role grants during startup; administrators assign the least-privilege page/action set. `fiber.admin` is an elevated area-moderator permission and is not seeded to any role.
