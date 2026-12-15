# ThemeSync

**Source:** [`web/src/components/ThemeSync.tsx`](../../../../web/src/components/ThemeSync.tsx)

Renders nothing. When the signed-in user's saved `theme` changes (login or profile refresh), applies it through `useThemeStore` from [`utils/theme.ts`](../../../../web/src/utils/theme.ts).

The theme list and logic live in `utils/theme.ts`:

- `THEMES`: the 22 theme ids and labels (`standard`, `standard-light`, `noc-terminal`, ... `copper-wire`). The server accepts only these ids (`AuthenticationService.ValidThemes`).
- `useThemeStore`: current theme, shared by the header light/dark toggle and the Account settings Appearance picker.
- `selectTheme(themeId, signedIn)`: applies a theme (cross-faded with `document.startViewTransition` where supported and motion is not reduced), saves it to `localStorage` (`noc_theme`), and posts it to `POST /api/v1/auth/update-theme` when signed in.
- `initTheme()`: applies the saved local theme before the first render (called from `main.tsx`).

Themes change colors only, never fonts or sizes, so switching does not shift layout. The theme is set as `data-theme` on `document.body`; any element can carry its own `data-theme` to preview another theme.
