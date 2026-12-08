import { create } from "zustand";

/** A starred view: a route path plus, for tabbed pages, the `?tab=` it opens. */
export interface Favorite {
  /** Link target, e.g. `/regional-grid?tab=hazards`. */
  to: string;
  /** Route path, used for the page-permission check, icon, and grouping. */
  path: string;
  /** Tab label, for a starred tab. */
  tab?: string;
}

const STORAGE_KEY = "noc_favorites";

// shortcut: favorites are per browser (keyed by username), not synced to the account; move to the server if operators share or switch workstations.
function readSaved(): Record<string, Favorite[]> {
  try { return JSON.parse(localStorage.getItem(STORAGE_KEY) || "{}"); } catch { return {}; }
}

interface FavoritesState {
  saved: Record<string, Favorite[]>;
  /** The tab a tabbed page is showing, published by `useTabParam` so the shell can star it. */
  activeTab: { path: string; id: string; label: string } | null;
  toggle: (username: string, favorite: Favorite) => void;
  setActiveTab: (tab: FavoritesState["activeTab"]) => void;
}

export const useFavorites = create<FavoritesState>((set, get) => ({
  saved: readSaved(),
  activeTab: null,
  toggle: (username, favorite) => {
    const list = get().saved[username] ?? [];
    const next = list.some(item => item.to === favorite.to)
      ? list.filter(item => item.to !== favorite.to)
      : [...list, favorite];
    const saved = { ...get().saved, [username]: next };
    localStorage.setItem(STORAGE_KEY, JSON.stringify(saved));
    set({ saved });
  },
  setActiveTab: activeTab => set({ activeTab }),
}));
