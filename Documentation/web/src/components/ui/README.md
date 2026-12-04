# Shared UI components (`web/src/components/ui/`)

Building blocks for redesigned pages. Built with Tailwind utilities on the theme tokens from [`styles/index.css`](../../styles/index.md), so every component follows the theme selector. No component library is used. In development, `#/ui-kit` ([`pages/UiKitPage.tsx`](../../../../../web/src/pages/UiKitPage.tsx)) shows them all; that route is left out of production builds.

Import each component from its own file (there is no barrel `index.ts`). A component's `className` prop joins classes with `cx` ([`utils/cx.ts`](../../../../../web/src/utils/cx.ts)) without conflict resolution: use it for layout (margin, width, grid placement), not to restyle the component.

| File | Exports | Notes |
|---|---|---|
| [`PageShell.tsx`](PageShell.md) | `PageShell`, `Panel`, `PageTab` (`useTabParam` is in `hooks/useTabParam.ts`) | Page frame, header, URL-backed tabs, bordered sections |
| `Button.tsx` | `Button` | `variant`: `primary` / `secondary` (default) / `ghost` / `danger`. `size`: `sm` / `md` / `icon` / `icon-sm`. `icon` takes a Lucide icon; `loading` swaps it for a spinner and disables the button. Defaults to `type="button"`; icon-only sizes need `aria-label`. Forwards refs. |
| `Form.tsx` | `Field`, `Input`, `Textarea`, `Select`, `Checkbox` | `Field` renders the label plus a `hint` or `error` and passes the control its `id`, `aria-describedby`, and `aria-invalid` through context. `Select` is the native select with the app chevron. `Checkbox` includes its label. Controls forward refs. |
| `SectionNav.tsx` | `SectionLayout`, `SectionHeader`, `Section`, `SectionGroup` | Settings-style layout: grouped section list (vertical rail at `lg`, scrolling row below) beside the active section, following the tabs pattern. `SectionHeader` is the title/description/status row at the top of a section. Used by Account settings. |
| `Badge.tsx` | `Badge`, `StatusDot`, `RiskBadge`, `Notice` (types and constants `Tone`, `TONE_TEXT`, `RISK_LEVELS`, `RiskLevel` are in `tones.ts`) | Tones: `neutral`, `accent`, `info`, `success`, `warning`, `alert`, `danger`, `violet`. `RiskBadge` maps `GREEN`–`RED` (any case) to the risk palette; unknown values render neutral. `StatusDot` `pulse` adds a soft ping. `Notice` is an inline result message (`info`, `success`, `warning`, `danger`; `danger` uses `role="alert"`). |
| `Data.tsx` | `Stat`, `Table`, `Th`, `Td`, `Skeleton`, `EmptyState`, `SegmentedControl` | `Table` scrolls sideways below `minWidth` (default 640px) and styles body rows (rule, hover); write `thead`/`tbody`/`tr` yourself. `SegmentedControl` is the small option switch for panel headers (`aria-pressed` buttons). |
| `Dialog.tsx` | `Dialog` | Native `<dialog>` modal: browser focus trap, Escape and backdrop click call `onClose`, content mounts only while `open`. `size`: `sm` / `md` / `lg`; `footer` holds right-aligned actions. |

The app shell (`Layout`) and `App.tsx` error/access screens use these components too.
