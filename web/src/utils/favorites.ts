import { create } from "zustand";

/** A starred view, saved on the account (`user.favorites`): a route path plus, for tabbed pages, the `?tab=` it opens. */
export interface Favorite {
  /** Link target, e.g. `/regional-grid?tab=hazards`. */
  to: string;
  /** Route path, used for the page-permission check, icon, and grouping. */
  path: string;
  /** Tab label, for a starred tab. */
  tab?: string | null;
}

/** The tab a tabbed page is showing, published by `useTabParam` so the shell can star it. */
export const useActiveTab = create<{
  activeTab: { path: string; id: string; label: string } | null;
  setActiveTab: (tab: { path: string; id: string; label: string } | null) => void;
}>(set => ({
  activeTab: null,
  setActiveTab: activeTab => set({ activeTab }),
}));

/** Move the favorite `to` into `target`'s place: after it when moving down, before it when moving up. */
export function moveFavorite(list: Favorite[], to: string, target: string): Favorite[] {
  const from = list.findIndex(favorite => favorite.to === to);
  const at = list.findIndex(favorite => favorite.to === target);
  if (from < 0 || at < 0 || from === at) return list;
  const next = list.filter(favorite => favorite.to !== to);
  next.splice(at, 0, list[from]);
  return next;
}

/** Add a favorite after the last one from the same page, so a page's stars stay together by default; else at the end. */
export function addFavorite(list: Favorite[], favorite: Favorite): Favorite[] {
  const last = list.map(item => item.path).lastIndexOf(favorite.path);
  return last < 0 ? [...list, favorite] : [...list.slice(0, last + 1), favorite, ...list.slice(last + 1)];
}
