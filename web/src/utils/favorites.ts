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
