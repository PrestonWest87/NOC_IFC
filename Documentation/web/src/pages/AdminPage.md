# AdminPage.tsx

**Source:** [`web/src/pages/AdminPage.tsx`](../../../../web/src/pages/AdminPage.tsx)

Administration page at `#/admin` (sidebar label **Administration**, page permission `Settings & Admin`). Personal settings live in [Account settings](AccountSettingsPage.md).

## Frame

`PageShell` with a `SectionLayout` (grouped, sticky section rail at `lg`; scrolling row on small screens). The active section is kept in the URL (`?tab=<id>`). Section ids match the `Tab: Settings -> ...` grant ids in `utils/permissions.ts`:

| Group | Section id | Label | Component |
|---|---|---|---|
| Operations | `facilities` | Facilities & sites | `FacilitiesSection` |
| | `resources` | Resource Allocation (administrator-only) | `ResourceAllocationSection` |
| | `email-contacts` | Email contacts | `EmailContactsSection` |
| | `network-orders` | Network orders & circuits | `NetworkOrdersSection` |
| | `assets` | Internal assets | `AssetsSection` |
| | `rss` | RSS sources | `RssSection` |
| Platform & access | `ai-smtp` | AI & integrations | `IntegrationsSection` |
| | `application` | Application settings | `ApplicationSection` |
| | `users` | Users & roles | `UsersSection` (+ `RoleEditor`) |
| | `audit-log` | Audit Log | `AuditLogSection` |
| Data & recovery | `retention` | Retention policies (administrator-only, read-only) | `RetentionSection` |
| | `backup` | Backup & restore | `BackupSection` |
| | `danger` | Danger zone | `DangerSection` |

## Access

- A section appears for its `Tab: Settings -> ...` grant; administrators see every section, including Resource Allocation and Retention policies, which have no tab grant. Retention policies shows the latest cleanup run from `GET /admin/maintenance/last-run` (refreshed every minute) above a static summary of the hourly `database_maintenance` rules in `SqliteDangerZoneStore`; update the summary when those rules change. With no sections, an empty state points to Account settings.
- Audit Log requires both the Settings & Admin page and its dedicated `Tab: Settings -> Audit Log` grant; the server applies the same checks to the data endpoint.
- Section visibility does not imply edit rights. Reference-data edits (facilities, contacts, network orders, assets, RSS), AI/SMTP edits, backup/restore, and the danger zone are administrator-only in the UI; Application settings and Users & roles check their own action grants. The API enforces every grant.
- When an administrator opens the page without `?tab=` while a restore is being tracked (`localStorage` `noc_restore_id`, see `pages/admin/restoreId.ts`), the page opens Backup & restore so restore progress resumes.

Each section is documented in [pages/admin](admin/README.md).
