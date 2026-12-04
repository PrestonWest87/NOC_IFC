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

- **Rail:** brand block, navigation grouped by `NAV_GROUPS` (Situational awareness, Operations, Analysis & administration) filtered with `hasPagePermission`; empty groups are omitted. Links are `NavLink`s; hovering or focusing a link preloads that page's lazy chunk. The footer shows the AIOps live-feed state (only for users with the `AIOps RCA` page, since only they open the socket), the user's initials, name, job title or role, and a log-out button.
- **Header:** menu button (`< lg`), `NOC IFC / <page>` breadcrumb from `PAGE_PERMISSION_MAP`, Central Time clock (`CentralClock`, isolated so its 15-second tick re-renders nothing else), and `ThemeToggle`, which switches between `standard` and `standard-light` and saves the choice like the Settings selector.
- **Main:** scrolling content region. Shows the recovery-email reminder for individual accounts whose recovery email is missing, unverified, or pending, then the page.

## Motion

Icon buttons are `Button` (`ghost`, `icon`/`icon-sm`) and the feed status is a `StatusDot` from `components/ui`. The drawer slides with `ease-snappy` over a fading, lightly blurred backdrop; nav links tint smoothly and nudge their icon on hover; the breadcrumb title fades on page change; the live-feed dot pings softly when connected and pulses while reconnecting. All motion respects `prefers-reduced-motion`.

## Props

| Prop | Type | Description |
|------|------|-------------|
| `children` | `ReactNode` | Page content rendered in the main area |
