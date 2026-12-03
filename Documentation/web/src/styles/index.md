# index.css

**Source:** [`web/src/styles/index.css`](../../../../web/src/styles/index.css)

## Overview

The single stylesheet entry imported by `main.tsx`. It sets up Tailwind CSS v4 (through the `@tailwindcss/vite` plugin in `vite.config.ts`) in three cascade layers, in this order:

| Layer | Contents |
|---|---|
| `theme` | Tailwind's default design tokens |
| `base` | The existing global styles: [theme.css](theme.md) (variables and element rules for inputs, tables, links, scrollbars) and `../themes/themes.css` (per-theme variable overrides) |
| `utilities` | Tailwind utility classes generated from class names found in the source |

Because utilities come last, a Tailwind class overrides a legacy element rule on the same element. Inline styles still win over both, so pages that have not been redesigned look the same.

Tailwind's reset (preflight) is not imported yet. Add `@import "tailwindcss/preflight.css" layer(base);` after the theme import once unconverted pages no longer depend on browser default styles.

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
