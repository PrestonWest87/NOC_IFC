# PageShell

**Source:** [`web/src/components/ui/PageShell.tsx`](../../../../../web/src/components/ui/PageShell.tsx)

## Overview

Standard frame for a page inside the app shell (`Layout`). Every redesigned page renders one `PageShell`, then lays out `Panel`s inside it. The access-denied (`PageGuard`) and page-error (`PageErrorBoundary`) screens in `App.tsx` use it too, with their message in an `EmptyState`.

There is no visible page header (no eyebrow, title, or description): the status bar already names the page, so content starts with the tab row. New pages should not add their own header or flavor text.

```tsx
const TABS = [{ id: "operational", label: "Operational" }, { id: "global", label: "Global Risk" }] as const;

export function DashboardPage() {
  const [tab, setTab] = useTabParam(TABS);
  return (
    <PageShell title="Global Dashboards" actions={<span>Updated 10:34 CT</span>}
      tabs={TABS} activeTab={tab} onTabChange={setTab}>
      {tab === "operational" && <Panel title="Priority incidents" flush>…</Panel>}
    </PageShell>
  );
}
```

## `PageShell` props

| Prop | Description |
|---|---|
| `title` | Sets `document.title` to `IFC · <title>` and a visually hidden `h1` (`sr-only`) for screen readers. Not shown on screen. |
| `actions` | Buttons or status text at the right end of the tab row, which continues the tab row's bottom rule; on phones they take their own line. Without tabs, a slim right-aligned row above the content. |
| `tabs`, `activeTab`, `onTabChange` | Optional tab row. Tabs render only when all three are given. |
| `keepMounted` | Keep the tab panel mounted across tab changes (it is otherwise re-keyed per tab), so a page can hide a tab holding unsaved work instead of unmounting it. |
| `width` | `contained` (default): max width 1460px, 1700px at `3xl`, 2100px at `4xl`. `full`: no max width, for map/board pages. |
| `children` | Page content. With tabs, it is wrapped in a `tabpanel` that fades in on each tab change. |

Horizontal padding matches the `Layout` status bar at each breakpoint so the page edge lines up with it.

## Tabs

The tab row uses Headless UI `TabGroup`/`TabList`/`Tab` (`role="tablist"`/`tab`, `aria-selected`, roving focus, and Left/Right/Home/End keys that also select). PageShell renders its own `role="tabpanel"` (labelled by the active tab) instead of Headless UI `TabPanel`s, so `keepMounted` can keep one panel element across tab changes. On narrow screens the row scrolls sideways.

`useTabParam(tabs)` (`web/src/hooks/useTabParam.ts`) stores the active tab in the URL as `?tab=<id>` (replacing the history entry), so a tab survives refresh and can be linked. An unknown or missing value falls back to the first tab. It also publishes the active tab to `useActiveTab` (`utils/favorites.ts`) so the shell's star button can save it.

## `Panel`

Bordered card section with an optional header (`title`, `description`, `action`). Body has padding by default; `flush` removes it for tables and maps and separates the header with a rule. `className` adds layout classes such as `mt-5` or grid placement.
