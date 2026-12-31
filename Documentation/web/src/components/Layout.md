# Layout

**Source:** [`web/src/components/Layout.tsx`](../../../../web/src/components/Layout.tsx)

## Overview

Workspace shell rendered once by `ProtectedLayout` in `App.tsx` and kept mounted across protected pages. Built with Tailwind utilities against the theme tokens in `styles/index.css`.

## Responsive behavior

| Width | Navigation rail |
|---|---|
| `< lg` (1024px) | Off-canvas drawer opened from the header menu button; closes on backdrop click, Escape, or navigation. Hidden (`invisible`) when closed so its links leave the tab order. |
| `lg`+ | Static rail, 232px |
| `3xl`+ (1600px) | 252px, wider header padding |
| `4xl`+ (2200px) | 280px |

## Structure

- **Rail:** the top-left favicon mark is a home link: it opens Global Dashboards when permitted, otherwise the first permitted and visible workspace page, falling back to Account settings. The adjacent organization/application text and navigation use current labels/icons from `GET /system/branding`; defaults are used while loading or on failure. Links remain filtered by `hasPagePermission` and each route's optional `visible` check (Admin requires `canOpenAdmin`); empty groups are omitted. Hovering/focusing a navigation link preloads its lazy chunk. The footer shows the AIOps live-feed state only for users with the `AIOps RCA` page, and the user card links to Account settings beside log out.
- **Icon rail:** at `lg` and up, the header button beside the page title collapses the navigation to a 64px icon-only rail (and back). The choice is stored in `localStorage` (`noc_nav_collapsed`). Collapsed, group headings, the brand text, and the account name are hidden; each link keeps its label as `aria-label` and shows it in a right-side `Tooltip` on hover or keyboard focus. The small-screen drawer always shows labels.
- **Starred:** A star button after the breadcrumb title adds or removes the current view from **Starred**.
  - Starred appears once at the top of the rail. The full drawer shows one row with a count; the icon rail shows a star. Select it to open a Headless UI `Menu` of starred views. The menu appears below the row in the drawer or to the right of the icon in the rail. When the list is empty, the menu explains how to star a page.
  - The Starred entry is highlighted when the current view is starred. On tabbed pages, the view includes the active tab from `useTabParam`. Its link is `<path>?tab=<id>`. The row shows the parent page's icon and tab name. Its accessible name and title use `<page> · <tab>`.
  - Stars appear in the user's saved order. A new star is inserted after the last star from the same page, or at the end if that page has no stars. This keeps a page's stars together unless the user reorders them.
  - With two or more stars, the user can drag one onto another. Native HTML drag and drop shows a grip on hover, dims the dragged row, and outlines the drop target. The user can also press Alt+↑/↓ on the highlighted star. A capture-phase key handler prevents the menu from also moving its highlight.
  - Each move saves the whole list through `moveFavorite`/`addFavorite` in `utils/favorites.ts`.
  - Favorites are saved on the account in `user.favorites` through `POST /auth/update-favorites`. They follow the user across browsers. The rail shows a saving state until refreshed user data arrives. Other open tabs refresh through `signalAuthUserRefresh`. If saving fails, the app shows a toast and reverts the change.
  - The rail hides entries for pages the user can no longer open. If the user's tab grant is removed, the entry falls back to the page's first tab.
- **Quick open:** Ctrl+K or Cmd+K (any platform) toggles [`CommandPalette`](CommandPalette.md), which searches the starred views, the visible sidebar pages and Account settings, and every tab or section of those pages the user can open (from `utils/pageTabs.ts`). The shell listens on `window`, matches `KeyboardEvent.code`, and lazy-loads the palette on first open.
- **Page/sub-tab audit:** on a protected workspace route or Account settings tab change, the shell posts one `page_viewed` event to `/audit-log/access` with the canonical page, route, and selected tab. The API records the authenticated actor and rejects pages or restricted tabs the user cannot open. Logging is best-effort so an audit-service error does not block navigation.
- **Header:** menu button (`< lg`), branded application/module breadcrumb with the star button, then the status-bar widgets described below. Theme styling and risk/status colors remain independent from configurable brand colors.
- **Main:** scrolling content region for the page. The rail and header use the default cursor and no text selection (app chrome); page content stays selectable.
- Icon-only shell buttons (menu, close, theme, log out) show tooltips through `Button`.
- **Recovery-email reminder:** `RecoveryEmailReminder` shows a persistent toast (key `recovery-email-reminder`) for individual accounts whose recovery email is missing, unverified, or pending, with an **Add it in Account settings** action (`#/account?tab=recovery`) when no request is pending. Dismissing it hides it for the browser session until the status changes (`sessionStorage` `noc_recovery_reminder_dismissed`); it is removed when the email is verified or the shell unmounts (sign-out).

## Motion

Icon buttons are `Button` (`ghost`, `icon`/`icon-sm`) and the feed status is a `StatusDot` from `components/ui`. The drawer slides with `ease-snappy` over a fading, lightly blurred backdrop; nav links tint smoothly on hover; the breadcrumb title fades on page change; the live-feed dot pings softly when connected and pulses while reconnecting. All motion respects `prefers-reduced-motion`.

## Props

| Prop | Type | Description |
|------|------|-------------|
| `children` | `ReactNode` | Page content rendered in the main area |

## Status bar

The header status bar uses widgets in `components/widgets/`: page title, `CloudWidget` and `CoreServicesWidget` (one `System status` group), and `ClockWidget`. During restores, `CoreServicesWidget` shows a Maintenance chip.

Both status widgets render `StatusMetric` (`widgets/StatusMetric.tsx`). Each metric shows a dot, label, and short value. The dot uses the worst level in this order: down, degraded, unknown, then OK. Hover or focus opens a wrapped `Tooltip wide interactive` list, which stays open while the pointer is over it. The accessible name includes the same details:

- **Cloud** (`CloudWidget`, only with `page.threat-telemetry` and `tab.threat-telemetry.cloud`): the number of active provider incidents from `GET /threat/cloud-outages?active_only=true` (every 2 minutes, shared cache with the Cloud services tab), filtered by the same `activeIncidents` rule as that tab (`pages/threat-telemetry/cloud.ts`), which excludes provider maintenance. Hover lists up to five incidents; selecting it opens `#/threat-telemetry?tab=cloud`.
- **Services** (`CoreServicesWidget`): OK count out of API, Database, Worker, Webhook, (for AIOps users) Live feed, and (with the Cloud services grant above) SAP, AWS, and Azure. Platform health comes from `GET /api/v1/system/status` every 15 s; hover lists each with its state and heartbeat age. A provider is degraded while it has an active Cloud services incident, OK otherwise, and unknown while checking or unavailable. Unconfigured SAP is left out of the count until an administrator sets its tenant status feed (`GET /threat/cloud-provider-config`), so an optional unset feed does not grey out the metric.

`ClockWidget` always shows three zones: Central Time on one baseline (monospace digits with seconds, small AM/PM in 12-hour mode, then zone and date; date hidden on phones), and beside it Eastern and UTC stacked without seconds. Selecting the clock switches all three between 12- and 24-hour time for the browser session (the toggle survives page changes but not a reload). The starting format is the account's `clock_24h` preference (Account settings → Appearance → Clock format); saving a new preference replaces any session toggle. It ticks once a second and is isolated so the tick re-renders nothing else. The theme toggle was removed (themes are in Account settings → Appearance), and the sidebar no longer shows the live-feed line.

`SystemMarquee` (`components/SystemMarquee.tsx`) shows bands above the status bar while a database restore is applied or a full backup is written, and while severe weather alerts are active. Each band has a pulsing tag, drifting stripes, and a scrolling message (paused on hover; a screen-reader status line carries the same text).

- **Restore** (red, takes priority): from `useRestoreNotice`. Shows the server's current step and percent, with a progress bar along the bottom edge (indeterminate while no percent is reported).
- **Backup** (amber): from `backup` in the shared `useSystemStatus` hook (`hooks/useSystemStatus.ts`), which polls every 15 s, or every 3 s while a backup runs. Shows the backup kind and start time. Very short backups may finish between polls.
- **Severe weather** (orange, below the restore/backup band): Uses current NWS alerts from `GET /regional/weather-alerts-log`. It includes alerts with `Severity` Extreme or Severe and any Extreme Wind alert. Flood events (any event containing "Flood") and USGS earthquake rows are excluded.

  The widget polls every 30 seconds and shares the Weather Alerts Log tab's query cache. Each alert shows its event, affected area, and expiry in CT. Only users with the Regional Grid page and `tab.regional-grid.alerts` see it; the endpoint requires that grant.
