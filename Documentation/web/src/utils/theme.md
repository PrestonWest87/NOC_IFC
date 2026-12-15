# Module: `web/src/utils/theme.ts`

**Source:** [`web/src/utils/theme.ts`](../../../../web/src/utils/theme.ts)

| Export | Behavior |
|---|---|
| `THEMES` | The 22 theme IDs and labels supported by the stylesheet's `[data-theme]` blocks and the account profile. |
| `initTheme()` | Called by [`main`](../main.md) before React renders: applies the browser's saved theme (`localStorage` `noc_theme`, default `standard`). |
| `useThemeStore` | Zustand store with the current theme; `setTheme` sets `body[data-theme]` and saves it locally. Shared by the Appearance picker and the header light/dark toggle. |
| `selectTheme(themeId, signedIn)` | Applies a theme, cross-fading with the View Transitions API when available and reduced motion is not requested, and, when signed in, saves it with `POST /auth/update-theme` (failures are ignored; the local choice stays). |

[`ThemeSync`](../components/ThemeSync.md) applies the account's saved theme after sign-in.
