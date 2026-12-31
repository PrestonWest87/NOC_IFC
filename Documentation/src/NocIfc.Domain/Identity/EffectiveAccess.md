# `EffectiveAccess`

**Source:** [`src/NocIfc.Domain/Identity/EffectiveAccess.cs`](../../../../src/NocIfc.Domain/Identity/EffectiveAccess.cs)

## Purpose

The single authorization decision point. HTTP permission filters, the AIOps WebSocket hub, and application commands all ask this value, so the same user and permission always get the same answer.

## Contract

| Member | Meaning |
|---|---|
| `Permissions` | Ordinal set of permission IDs (union across the user's roles). |
| `SiteTypes` | Ordinal set of site types (union across the user's roles). |
| `Has(id)`, `HasAny(ids)` | Exact, case-sensitive ID membership. Unknown IDs grant nothing beyond themselves. |
| `CanAccessSiteType(type)` | Exact membership; `null` is denied. |
| `IsAdministrator` | Holds `system.admin` (`SystemAdmin` constant). |
| `None` | No permissions and no site types (users with no roles). |

Full administrative access is expanded before construction (`PermissionCatalog.ExpandAdministrator`), so callers never special-case administrators. See [Permissions](../../../administration/PERMISSIONS.md).
