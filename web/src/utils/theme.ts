import { create } from "zustand";
import api from "./api";

/** Theme identifiers and labels supported by the stylesheet and account profile. */
export const THEMES = [
  { id: "standard", label: "Standard" },
  { id: "standard-light", label: "Standard Light" },
  { id: "noc-terminal", label: "NOC Terminal" },
  { id: "high-contrast", label: "High Contrast (Dark)" },
  { id: "cyberpunk", label: "Cyberpunk" },
  { id: "solarized-dark", label: "Solarized Dark" },
  { id: "midnight-ocean", label: "Midnight Ocean" },
  { id: "arctic-command", label: "Arctic Command" },
  { id: "ember-watch", label: "Ember Watch" },
  { id: "forest-ops", label: "Forest Ops" },
  { id: "amethyst-grid", label: "Amethyst Grid" },
  { id: "slate-steel", label: "Slate Steel" },
  { id: "paper-light", label: "Paper Light" },
  { id: "nordic-frost", label: "Nordic Frost" },
  { id: "dracula-console", label: "Dracula Console" },
  { id: "synthwave", label: "Synthwave" },
  { id: "desert-signal", label: "Desert Signal" },
  { id: "olive-command", label: "Olive Command" },
  { id: "mono-ops", label: "Monochrome Ops" },
  { id: "rose-pine", label: "Rose Pine" },
  { id: "oceanic-teal", label: "Oceanic Teal" },
  { id: "copper-wire", label: "Copper Wire" },
];

const STORAGE_KEY = "noc_theme";

/** Read the local fallback theme before authenticated account state is available. */
function getSavedTheme(): string {
  return localStorage.getItem(STORAGE_KEY) || "standard";
}

/** Apply the document theme and persist the local browser preference. */
function applyTheme(themeId: string) {
  document.body.setAttribute("data-theme", themeId);
  localStorage.setItem(STORAGE_KEY, themeId);
}

/** Current theme shared by the Settings selector and the header light/dark toggle. */
export const useThemeStore = create<{ theme: string; setTheme: (themeId: string) => void }>((set) => ({
  theme: getSavedTheme(),
  setTheme: (theme) => {
    applyTheme(theme);
    set({ theme });
  },
}));

/** Apply a theme and, when signed in, save it to the account profile. */
export function selectTheme(themeId: string, signedIn: boolean) {
  const apply = () => useThemeStore.getState().setTheme(themeId);
  // Cross-fade the whole page between palettes where the View Transitions API exists.
  if (document.startViewTransition && !matchMedia("(prefers-reduced-motion: reduce)").matches) {
    document.startViewTransition(apply);
  } else {
    apply();
  }
  if (signedIn) api.post("/auth/update-theme", { theme: themeId }).catch(() => {});
}

/** Restore the locally saved theme before the React tree is rendered. */
export function initTheme() {
  applyTheme(getSavedTheme());
}
