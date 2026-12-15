# `PermissionCatalog`

**Source:** [`src/NocIfc.Application/Features/Identity/PermissionCatalog.cs`](../../../../../src/NocIfc.Application/Features/Identity/PermissionCatalog.cs)

## Purpose

Loads the shared embedded `contracts/permission_catalog.json` and exposes canonical page/action/tab keys to C# authorization and role validation.

## Behavior

The static JSON document is loaded from the Application assembly resource at first type use. `PageKeys` and `AdministratorActionKeys` cache catalog keys; `ContainsPage` and `ContainsGrant` use ordinal equality. `RouteForPage`, `HasTabGrants`, `ContainsTabForPage`, and `IsAdministratorOnlyTab` support validated page/sub-tab activity records. Missing embedded catalog data fails fast during startup/use rather than silently accepting unknown grants.

The Fiber Incident Console page and its Create/Manage/Send/Close actions are explicit catalog entries. They are not unioned into existing analyst/custom-role grants during startup; administrators assign the least-privilege page/action set.
