# Module: `web/src/utils/favorites.ts`

**Source:** [`web/src/utils/favorites.ts`](../../../../web/src/utils/favorites.ts)

Starred views saved on the account (`user.favorites`, stored in `users.favorites`; server rules in [`FavoriteView`](../../../src/NocIfc.Domain/Identity/FavoriteView.md)).

| Export | Behavior |
|---|---|
| `Favorite` | `{ to, path, tab? }`: `to` is the link target (`/regional-grid?tab=hazards`), `path` the route used for the page-permission check, icon, and grouping, and `tab` the tab label for a starred tab. |
| `useActiveTab` | Zustand store holding the tab a page is showing, published by [`useTabParam`](../hooks/useTabParam.md) so the shell's star button can save it. |
| `addFavorite(list, favorite)` | Inserts after the last favorite of the same page, so a page's stars stay together; otherwise appends. |
| `moveFavorite(list, to, target)` | Moves the favorite `to` into `target`'s position (after it when moving down, before it when moving up); returns the list unchanged for an unknown or identical target. |

The sidebar ([`Layout`](../components/Layout.md)) shows, stars, and reorders the list, and the quick-open palette ([`CommandPalette`](../components/CommandPalette.md)) lists it; the page permission is checked again when a favorite is shown.
