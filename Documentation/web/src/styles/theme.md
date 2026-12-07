# theme.css

## Overview

Root-level CSS custom properties defining the default "Standard" dark theme. The file holds variables only: global element styles were removed with the frontend redesign, and components style themselves with Tailwind utilities (see [components/ui](../components/ui/README.md)). It is imported into the Tailwind `base` layer by [index.css](index.md).

---

## CSS Custom Properties (`:root`)

### Background Colors

| Variable | Value | Description |
|----------|-------|-------------|
| `--bg-primary` | `#10161d` | Deep slate; primary page background |
| `--bg-secondary` | `#151c24` | Dark slate; sidebar background |
| `--bg-tertiary` | `#202a34` | Medium slate; hover/active states |
| `--bg-card` | `#181f27` | Muted navy; card and panel backgrounds |
| `--bg-card-hover` | `#202a34` | Card hover state |
| `--bg-input` | `#131a21` | Very dark slate; form input backgrounds |

### Border Colors

| Variable | Value | Description |
|----------|-------|-------------|
| `--border-primary` | `#303b46` | Primary border color |
| `--border-secondary` | `#242e38` | Secondary/subtle border color |

### Text Colors

| Variable | Value | Description |
|----------|-------|-------------|
| `--text-primary` | `#e8edf0` | Light gray; primary text |
| `--text-secondary` | `#aab4bc` | Medium gray; secondary/meta text |
| `--text-muted` | `#788692` | Darker gray; muted/hint text |

### Accent Colors

| Variable | Value | Description |
|----------|-------|-------------|
| `--accent-blue` | `#83a9ca` | Primary action and link blue |
| `--accent-cyan` | `#73bdb3` | Cyan for branding and highlights |
| `--accent-green` | `#84b994` | Success/operational green |
| `--accent-yellow` | `#d7a866` | Warning yellow |
| `--accent-orange` | `#e08f5f` | Severe/orange alert |
| `--accent-red` | `#df7478` | Error/critical red |
| `--accent-purple` | `#aa99c3` | Purple accent |
| `--accent-pink` | `#d68fb0` | Pink accent |

### Risk Level Colors

| Variable | Value | Description |
|----------|-------|-------------|
| `--risk-green` | `#01a46d` | GREEN risk level |
| `--risk-blue` | `#377fc7` | BLUE risk level |
| `--risk-yellow` | `#eab308` | YELLOW risk level |
| `--risk-orange` | `#f97316` | ORANGE risk level |
| `--risk-red` | `#ef4444` | RED risk level |

### Shade (Background Tint) Colors

| Variable | Value | Description |
|----------|-------|-------------|
| `--shade-green` | `rgba(1, 164, 109, 0.15)` | Green tint background |
| `--shade-blue` | `rgba(55, 127, 199, 0.15)` | Blue tint background |
| `--shade-yellow` | `rgba(234, 179, 8, 0.15)` | Yellow tint background |
| `--shade-orange` | `rgba(249, 115, 22, 0.15)` | Orange tint background |
| `--shade-red` | `rgba(239, 68, 68, 0.15)` | Red tint background |

### Typography

| Variable | Value | Description |
|----------|-------|-------------|
| `--font-mono` | `'JetBrains Mono Variable', ui-monospace, 'Cascadia Mono', Consolas, monospace` | Monospace font stack |
| `--font-sans` | `'Inter Variable', 'Segoe UI', system-ui, -apple-system, sans-serif` | Sans-serif font stack |

### Border Radius

| Variable | Value | Description |
|----------|-------|-------------|
| `--radius-sm` | `4px` | Small border radius (buttons, badges) |
| `--radius-md` | `8px` | Medium border radius (cards) |
| `--radius-lg` | `12px` | Large border radius (modals) |

### Shadows

| Variable | Value | Description |
|----------|-------|-------------|
| `--shadow-sm` | `0 1px 2px rgba(0, 0, 0, 0.3)` | Subtle card shadow |
| `--shadow-md` | `0 4px 6px rgba(0, 0, 0, 0.4)` | Medium elevation shadow |
| `--shadow-lg` | `0 10px 25px rgba(0, 0, 0, 0.5)` | High elevation shadow (modals) |

---

## Dependencies

| Dependency | Purpose |
|-----------|---------|
| None | Standalone CSS file; imported by the application entry point |
