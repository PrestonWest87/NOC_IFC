# PageShell

**Source:** [`web/src/components/ui/PageShell.tsx`](../../../../../web/src/components/ui/PageShell.tsx)

## Overview

Standard frame for a page inside the app shell (`Layout`). Every redesigned page renders one `PageShell`, then lays out `Panel`s inside it. The access-denied (`PageGuard`) and page-error (`PageErrorBoundary`) screens in `App.tsx` use it too.

```tsx
const TABS = [{ id: "operational", label: "Operational" }, { id: "global", label: "Global Risk" }] as const;

export function DashboardPage() {
  const [tab, setTab] = useTabParam(TABS);
  return (
    <PageShell eyebrow="Operations · Central region" title="Global Dashboards"
      description="A concise read on current posture." actions={<span>Updated 10:34 CT</span>}
      tabs={TABS} activeTab={tab} onTabChange={setTab}>
      {tab === "operational" && <Panel title="Priority incidents" flush>…</Panel>}
    </PageShell>
  );
}
```

## `PageShell` props

| Prop | Description |
|---|---|
| `eyebrow` | Small uppercase accent line above the title (`Area · Context`). |
| `title` | Page heading (`h1`); also sets `document.title` to `<title> · NOC Intelligence Fusion Center`. |
| `description` | One-line summary under the title. |
| `actions` | Right side of the header: buttons or status text. Stacks under the title on small screens. |
| `tabs`, `activeTab`, `onTabChange` | Optional tab row. Tabs render only when all three are given. |
| `width` | `contained` (default): max width 1460px, 1700px at `3xl`, 2100px at `4xl`. `full`: no max width, for map/board pages. |
| `children` | Page content. With tabs, it is wrapped in a `tabpanel` that fades in on each tab change. |

Horizontal padding matches the `Layout` header at each breakpoint so the page edge lines up with the breadcrumb.

## Tabs

`TabList` follows the WAI-ARIA tabs pattern: `role="tablist"`/`tab`/`tabpanel`, `aria-selected`, roving `tabIndex`, and Left/Right/Home/End keys. On narrow screens the row scrolls sideways.

`useTabParam(tabs)` (`web/src/hooks/useTabParam.ts`) stores the active tab in the URL as `?tab=<id>` (replacing the history entry), so a tab survives refresh and can be linked. An unknown or missing value falls back to the first tab.

## `Panel`

Bordered card section with an optional header (`title`, `description`, `action`). Body has padding by default; `flush` removes it for tables and maps and separates the header with a rule. `className` adds layout classes such as `mt-5` or grid placement.
