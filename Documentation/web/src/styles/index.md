# index.css

**Source:** [`web/src/styles/index.css`](../../../../web/src/styles/index.css)

## Overview

The single stylesheet entry imported by `main.tsx`. It sets up Tailwind CSS v4 (through the `@tailwindcss/vite` plugin in `vite.config.ts`) in three cascade layers, in this order:

| Layer | Contents |
|---|---|
| `theme` | Tailwind's default design tokens |
| `base` | Tailwind's preflight reset, [theme.css](theme.md) (Standard theme variables), `../themes/themes.css` (per-theme variable overrides), and a small base block: body colors and font, thin themed scrollbars, a pointer cursor on enabled interactive controls (buttons, `role="button"`, selects, `summary`, checkbox/radio/file/color/range inputs; Tailwind v4's reset leaves buttons on the default arrow), a not-allowed cursor on `:disabled`/`aria-disabled="true"`, and the `:focus-visible` ring |
| `utilities` | Tailwind utility classes generated from class names found in the source |

There are no other global element styles. Components style themselves with utilities; the shared ones live in [components/ui](../components/ui/README.md). Pages that have not been redesigned rely on their inline styles.

## Theme tokens

`@theme inline` maps the app's theme variables to Tailwind color names, so utilities follow the theme selector (including the light theme):

| Tailwind color | App variable |
|---|---|
| `canvas`, `surface`, `surface-raised` | `--bg-primary`, `--bg-secondary`, `--bg-tertiary` |
| `card`, `card-hover`, `field` | `--bg-card`, `--bg-card-hover`, `--bg-input` |
| `line`, `line-subtle` | `--border-primary`, `--border-secondary` |
| `fg`, `fg-secondary`, `fg-muted` | `--text-primary`, `--text-secondary`, `--text-muted` |
| `accent-{blue,cyan,green,yellow,orange,red,purple,pink}` | `--accent-*` |
| `risk-{green,blue,yellow,orange,red}`, `shade-{...}` | `--risk-*`, `--shade-*` |

For example: `bg-card text-fg-muted border border-line rounded-md`. `font-sans`, `font-mono`, `rounded-sm/md/lg`, and `shadow-sm/md/lg` resolve to the app's values because `theme.css` defines the same variable names in a later layer.

Two breakpoints extend the defaults for widescreen operations displays (16:10 at 1680x1050, 1920x1200, 2560x1600): `3xl` (100rem / 1600px) and `4xl` (137.5rem / 2200px). The app shell (`components/Layout.tsx`) widens its rail at each.

## Motion

A second `@theme` block defines motion tokens: `ease-snappy`, `animate-page-in` (route content rises and fades in), `animate-fade-in`, `animate-icon-swap` (header theme icon), and `animate-progress` (indeterminate page-loading bar). The stylesheet also adds a global `:focus-visible` ring in the accent color, a 0.28s duration for the View Transitions theme cross-fade, and a `prefers-reduced-motion: reduce` rule that cuts all animations and transitions to near zero.

## Map popups

MapLibre popups use the theme's card colors (`--bg-card`, `--text-primary`, `--border-primary`) with a muted close button and a tip in the border color. The selectors carry an extra `.maplibregl-popup` class so they outrank `maplibre-gl.css`, which loads after this stylesheet.

## Browser print documents

The `.report-print-document` and `.regional-brief-print` roots stay off-screen and hidden in normal page view. `printReport` adds `body.report-printing`; Regional Grid print actions use `body.regional-brief-printing`. The corresponding `@media print` rules hide the application shell, expose only the selected report portal, and apply print color adjustment. Letter-page rules and content break behavior keep Markdown, weather charts, and tables printable. Report cover colors are supplied through `--report-primary`/`--report-accent` and remain separate from theme, risk, and status palettes. Browsers create the PDF through their native print dialog.
