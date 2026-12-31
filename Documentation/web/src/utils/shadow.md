# `shadow`

**Source:** [`web/src/utils/shadow.ts`](../../../../web/src/utils/shadow.ts)

Stores the selected role names for role-shadowing preview in the current tab's `sessionStorage` under `noc_shadow_roles`. `getShadowRoles` returns only string entries from a stored array and returns an empty list when the value cannot be read or parsed.

`shadowParam` URI-encodes each role name and joins the values with commas for the `X-Shadow-Roles` HTTP header and WebSocket `shadow` query. `startShadow` saves the selection and reloads the workspace; `stopShadow` clears it and reloads Administration. The selection is tab-scoped and is not an identity or authorization token.

The server applies the restriction only to authenticated `system.admin` sessions and performs the authorization checks. See [`ShadowAccess`](../../../src/NocIfc.Application/Features/Identity/ShadowAccess.md) and [role shadowing preview](../../../administration/PERMISSIONS.md#role-shadowing-preview).
