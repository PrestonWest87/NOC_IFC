# Hook: `web/src/hooks/useTabParam.ts`

**Source:** [`web/src/hooks/useTabParam.ts`](../../../../web/src/hooks/useTabParam.ts)

`useTabParam(tabs)` returns `[active, setActive]` for a tabbed page and keeps the active tab in the URL (`?tab=`), so a tab survives refresh and can be linked to or starred. An unknown or missing value falls back to the first tab in `tabs`; pages pass only the tabs the user may see (from [`pageTabs`](../utils/pageTabs.md)), so a link to a hidden tab opens the first visible one. `setActive` replaces the history entry instead of pushing one and keeps other query parameters.

While mounted it publishes `{ path, id, label }` of the active tab to `useActiveTab` in [`favorites`](../utils/favorites.md), so the shell can star the current tab, and clears it on unmount.
