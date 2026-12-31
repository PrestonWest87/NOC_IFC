# Permissions

**Source:** [`web/src/utils/permissions.ts`](../../../../web/src/utils/permissions.ts)

## Overview

Frontend visibility checks over the session user's `permissions` (effective permission IDs from `/auth/me` and the login response). The server is authoritative; these helpers only hide controls the API would refuse. See [Permissions](../../../administration/PERMISSIONS.md).

## Constants

- `TAB_PERMISSION_MAP`: per workspace, `{ permissionId: tabKey }`, mapping catalog tab IDs (for example `tab.dashboards.operational`) to each page's internal tab value. The `settings` group also maps `resources.settings.manage` to the Resource Allocation section, which is not a catalog tab.
- `PAGE_PERMISSION_IDS`: page labels used in routes, titles, and audit records (`Settings & Admin`) mapped to page IDs (`page.admin`).

## Functions

| Function | Behavior |
|---|---|
| `isAdministrator(user)` | True when `user.permissions` includes `system.admin`. |
| `hasPagePermission(user, page)` | Accepts a page label or page ID; true when the user holds that page ID. |
| `hasActionPermission(user, id)` | True when the user holds the permission ID. |
| `getAllowedTabs(permissions, pageKey)` | Returns the tab keys for the permission IDs the user holds in that workspace. |
| `canOpenAdmin(user)` | True with `page.admin` and at least one Administration section permission. Controls the Admin navigation link and the `#/settings` redirect. |

`PermissionUser` carries `roles` (display only) and `permissions`.
