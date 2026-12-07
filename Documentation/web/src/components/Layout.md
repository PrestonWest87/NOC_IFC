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

- **Rail:** brand block, navigation grouped by `NAV_GROUPS` (Situational awareness, Operations, Analysis & administration) filtered with `hasPagePermission` and each route's optional `visible` check (Admin requires `canOpenAdmin`); labels use the route `label` when set. Empty groups are omitted. Links are `NavLink`s; hovering or focusing a link preloads that page's lazy chunk. The footer shows the AIOps live-feed state (only for users with the `AIOps RCA` page, since only they open the socket), and the user card: initials and name linking to Account settings (`/account`, preloaded on hover/focus, highlighted while open), beside a log-out button.
- **Icon rail:** at `lg` and up, the header button beside the page title collapses the navigation to a 64px icon-only rail (and back). The choice is stored in `localStorage` (`noc_nav_collapsed`). Collapsed, group headings, the brand text, and the account name are hidden; each link keeps its label as `aria-label` and shows it in a right-side `Tooltip` on hover or keyboard focus. The small-screen drawer always shows labels.
- **Header:** menu button (`< lg`), `NOC IFC / <page>` breadcrumb from `ROUTE_TITLES`, Central Time clock (`CentralClock`, isolated so its 15-second tick re-renders nothing else), and `ThemeToggle`, which switches between `standard` and `standard-light` and saves the choice like the Settings selector.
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

The header is a status bar (`components/StatusBar.tsx`): page title, `SystemStatusTicks`, and a Central Time clock. `SystemStatusTicks` shows a Maintenance chip during restores and two metrics, each a dot (worst level: down, then degraded, then unknown, then OK), a label, and a short value, with a wrapped hover/focus list (`Tooltip wide`) and an accessible name carrying the same details:

- **Cloud** (only with the Threat Telemetry page and `Tab: Threat Telemetry -> Cloud Services`): the number of active provider incidents from `GET /threat/cloud-outages?active_only=true` (every 2 minutes, shared cache with the Cloud services tab), filtered by the same `activeIncidents` rule as that tab (`pages/threat-telemetry/cloud.ts`). Hover lists up to five incidents; selecting it opens `#/threat-telemetry?tab=cloud`. The Cloud services tab is unchanged.
- **Services**: OK count out of API, Database, Worker, Webhook, and (for AIOps users) Live feed, from `GET /api/v1/system/status` every 15 s. Hover lists each with its state and heartbeat age.

The clock is on one baseline: monospace 12-hour digits with seconds (fixed width), small AM/PM, then zone and date (date hidden on phones). The theme toggle was removed (themes are in Account settings → Appearance), and the sidebar no longer shows the live-feed line.

`SystemMarquee` (`components/SystemMarquee.tsx`) shows a band above the status bar while a database restore is applied or a full backup is written. The band has a pulsing tag, drifting stripes, and a scrolling message (paused on hover; a screen-reader status line carries the same text).

- **Restore** (red, takes priority): from `useRestoreNotice`. Shows the server's current step and percent, with a progress bar along the bottom edge (indeterminate while no percent is reported).
- **Backup** (amber): from `backup` in the shared `useSystemStatus` hook (`hooks/useSystemStatus.ts`), which polls every 15 s, or every 3 s while a backup runs. Shows the backup kind and start time. Very short backups may finish between polls.
