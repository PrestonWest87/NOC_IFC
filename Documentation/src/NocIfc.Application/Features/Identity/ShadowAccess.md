# `ShadowAccess`

**Source:** [`src/NocIfc.Application/Features/Identity/ShadowAccess.cs`](../../../../../src/NocIfc.Application/Features/Identity/ShadowAccess.cs)

Builds a restricted access view for a full administrator who previews the application as selected roles. It accepts a comma-separated list of URI-escaped role names in `X-Shadow-Roles`, considers at most 32 names, ignores unknown roles, and combines the selected roles' permissions and site types.

The request is unchanged when the header is empty or the authenticated user is not an administrator. If a selected role itself grants `system.admin`, the effective view expands to the administrator catalog and current site types. The returned user keeps the administrator identity and is marked `IsShadow`; actions and audit records remain under that administrator. Shadowing narrows authorization for the request; it does not impersonate a different user or grant access.

The API also applies this policy to AIOps WebSocket requests. See [role shadowing preview](../../../../administration/PERMISSIONS.md#role-shadowing-preview) and the frontend [`shadow.ts`](../../../../web/src/utils/shadow.md).
