# `FavoriteView`

**Source:** [`src/NocIfc.Domain/Identity/FavoriteView.cs`](../../../../src/NocIfc.Domain/Identity/FavoriteView.cs)

## Purpose

One sidebar-starred view saved on the user account: `To` (the link target, including any `?tab=`), `Path` (the SPA route), and the optional `Tab` label. The list travels on [`LoginUser.Favorites`](LoginUser.md) and is stored as JSON in `users.favorites`.

## Rules

The record carries no validation. [`AuthenticationService.UpdateFavoritesAsync`](../../NocIfc.Application/Features/Identity/AuthenticationService.md) enforces the contract before [`SqliteAuthenticationStore`](../../NocIfc.Infrastructure/Persistence/Sqlite/SqliteAuthenticationStore.md) replaces the whole list:

- At most 50 entries; no two with the same `To`.
- `Path` is 1–100 characters, starts with `/` but not `//`, and has no `?` or `#`, so a stored link can only navigate inside the app.
- `To` is at most 300 characters and equals `Path` or starts with `Path?`.
- `Tab` is at most 100 characters.

Any violation, or an inactive/missing user, raises `ArgumentException`, which [`POST /auth/update-favorites`](../../../reference/API.md#post-authupdate-favorites) returns as 400 with the saved list unchanged. The frontend side is [`utils/favorites.ts`](../../../web/src/utils/favorites.md).
