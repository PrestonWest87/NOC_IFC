# Utility: `pageTabs`

**Source:** [`web/src/utils/pageTabs.ts`](../../../../web/src/utils/pageTabs.ts)

Tab and settings-section definitions for every tabbed page, kept outside the lazily loaded page modules so the shell's [`CommandPalette`](../components/CommandPalette.md) can list them without loading the pages. Each page imports its own source from here, so a tab's label and visibility rule are defined once.

- `PageTabDef`: `id`, `label`, optional `grant` (the `TAB_PERMISSION_MAP` id when it differs from `id`), optional `when(user)` rule, and, for settings-style pages, `group`, `icon`, and `danger`.
- `TabSource`: optional `grants` (the `TAB_PERMISSION_MAP` key that gates the tabs; omitted means every tab opens with the page grant) and `tabs`.
- `visibleTabs(user, source)`: the tabs the user may open. A tab needs its grant (administrators have every grant) and must pass its `when` rule, which also applies to administrators.
- `groupSections(tabs)`: groups settings sections under their `group` headings in definition order, for `SectionLayout`.
- `TabIdOf<typeof SOURCE>`: the page's tab-id union.
- `PAGE_TABS`: sources by route path, used by the palette.

| Source | Page | Rule |
|---|---|---|
| `DASHBOARD_TABS`, `THREAT_TELEMETRY_TABS`, `AIOPS_RCA_TABS` | Global Dashboards, Threat Telemetry, AIOps RCA | Numbered tab grants |
| `REGIONAL_GRID_TABS`, `SHIFT_LOGBOOK_TABS`, `REPORTING_TABS` | Regional Grid, Shift Logbook, Reporting | Tab id is the grant id |
| `RESOURCES_TABS` | Resource Allocation | No tab grants |
| `OPERATIONAL_EMAIL_TABS` | Operational Email | Template defaults and Signatures are administrator-only (`when`) |
| `ADMIN_SECTIONS` | Administration | `Tab: Settings -> ...` grants; Resource Allocation has none, so only administrators see it |
| `ACCOUNT_SECTIONS` | Account settings | Recovery email hidden for display accounts (`when`) |
