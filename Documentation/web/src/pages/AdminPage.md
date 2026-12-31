# AdminPage.tsx

**Source:** [`web/src/pages/AdminPage.tsx`](../../../../web/src/pages/AdminPage.tsx)

Administration page at `#/admin` (sidebar label **Administration**, page permission `Settings & Admin`). Personal settings live in [Account settings](AccountSettingsPage.md).

## Frame

`PageShell` with a `SectionLayout` (grouped, sticky section rail at `lg`; scrolling row on small screens). The active section is kept in the URL (`?tab=<id>`). Section ids match the `tab.admin.*` grant ids in `utils/permissions.ts`:

| Group | Section id | Label | Component |
|---|---|---|---|
| Operations | `facilities` | Facilities & sites | `FacilitiesSection` |
| | `resources` | Resource Allocation (`resources.settings.manage`) | `ResourceAllocationSection` |
| | `email-contacts` | Email contacts | `EmailContactsSection` |
| | `network-orders` | Network orders & circuits | `NetworkOrdersSection` |
| | `assets` | Internal assets | `AssetsSection` |
| | `rss` | RSS sources | `RssSection` |
| Platform & access | `ai-smtp` | AI & integrations | `IntegrationsSection` |
| | `auth` | Auth | `AuthSection` |
| | `application` | Application settings | `ApplicationSection` |
| | `users` | Users & roles | `UsersSection` (+ `RoleEditor`) |
| | `audit-log` | Audit Log | `AuditLogSection` |
| | `backup` | Backup & restore | `BackupSection` |
| | `danger` | Danger zone | `DangerSection` |

## Access

- A section appears for its `tab.admin.*` permission; Resource Allocation, which has no tab, appears for `resources.settings.manage`. Administrators hold every permission. With no sections, an empty state points to Account settings.
- Audit Log requires both the Settings & Admin page and its dedicated `tab.admin.audit-log` grant; the server applies the same checks to the data endpoint.
- Section visibility does not imply edit rights. Reference-data edits need their area ability (`settings.facilities.manage`, `settings.email-contacts.manage`, `settings.network-orders.manage`, `settings.assets.manage`, `settings.rss.manage`), as do AI/SMTP (`settings.ai-smtp.manage`), Auth (`settings.auth.manage`), backup/restore (`backup.manage`), and the danger zone (`danger-zone.execute`); Application settings and Users & roles check their own action grants. Application branding is editable only with `settings.application.manage`. The API enforces every grant.
- When a user with `backup.manage` opens the page without `?tab=` while a restore is being tracked (`localStorage` `noc_restore_id`, see `pages/admin/restoreId.ts`), the page opens Backup & restore so restore progress resumes.

Each section is documented in [pages/admin](admin/README.md).
