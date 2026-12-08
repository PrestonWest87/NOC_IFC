import { useState } from "react";
import { Combobox, ComboboxInput, ComboboxOption, ComboboxOptions, DialogPanel, DialogTitle, Dialog as HDialog } from "@headlessui/react";
import { CornerDownLeft, Search, type LucideIcon } from "lucide-react";
import { useNavigate } from "react-router-dom";

/** One palette destination: a route (with any `?tab=`), its label, a group hint, and an icon. */
export interface PaletteItem {
  to: string;
  label: string;
  hint: string;
  icon: LucideIcon;
}

/** Every space-separated term must appear in the label or hint (case-insensitive), in any order. */
function matchesQuery(item: Pick<PaletteItem, "label" | "hint">, query: string) {
  const text = `${item.label} ${item.hint}`.toLocaleLowerCase();
  return query.toLocaleLowerCase().split(/\s+/).filter(Boolean).every(term => text.includes(term));
}

/** Shortcut label for the hint row; the shell accepts Ctrl+K and Cmd+K everywhere. */
const SHORTCUT = /Mac|iPhone|iPad/.test(navigator.userAgent) ? "⌘K" : "Ctrl+K";

/**
 * Quick-open palette (Ctrl+K or Cmd+K from the shell): type to filter, arrow keys to move, Enter to open, Escape to close.
 * Built on Headless UI Dialog (focus trap/restore) and Combobox (keyboard list navigation). The shell mounts it only while open.
 */
export function CommandPalette({ onClose, items }: { onClose: () => void; items: PaletteItem[] }) {
  const [query, setQuery] = useState("");
  const navigate = useNavigate();
  const visible = items.filter(item => matchesQuery(item, query));

  return (
    <HDialog open onClose={onClose} className="relative z-[1100]">
      <div className="fixed inset-0 bg-black/50 backdrop-blur-[2px]" aria-hidden />
      <div className="fixed inset-0 flex justify-center p-4 pt-[15vh]">
        <DialogPanel className="flex h-fit max-h-[70dvh] w-[min(36rem,calc(100vw-2rem))] animate-fade-in flex-col border border-line bg-card text-fg shadow-lg">
          <DialogTitle className="sr-only">Go to page</DialogTitle>
          <Combobox<PaletteItem | null> value={null} onChange={item => { if (item) { navigate(item.to); onClose(); } }}>
            <div className="flex items-center gap-3 border-b border-line px-4">
              <Search className="size-4 shrink-0 text-fg-muted" aria-hidden />
              <ComboboxInput autoFocus aria-label="Go to page" placeholder="Go to a page, tab, or starred view…" value={query}
                onChange={event => setQuery(event.target.value)}
                className="h-12 min-w-0 flex-1 bg-transparent text-sm text-fg placeholder:text-fg-muted focus:outline-none" />
              <kbd className="rounded-sm border border-line px-1.5 py-0.5 font-mono text-[10px] text-fg-muted">Esc</kbd>
            </div>
            <ComboboxOptions static className="min-h-0 overflow-y-auto p-1 empty:hidden">
              {visible.map(item => (
                <ComboboxOption key={`${item.hint}:${item.to}`} value={item}
                  className="group flex h-10 cursor-pointer items-center gap-3 rounded-sm px-3 text-[13px] text-fg-secondary data-focus:bg-surface-raised data-focus:text-fg">
                  <item.icon className="size-4 shrink-0" strokeWidth={1.7} aria-hidden />
                  <span className="min-w-0 flex-1 truncate">{item.label}</span>
                  <span className="shrink-0 text-[11px] text-fg-muted">{item.hint}</span>
                  <CornerDownLeft className="invisible size-3.5 shrink-0 text-fg-muted group-data-focus:visible" aria-hidden />
                </ComboboxOption>
              ))}
            </ComboboxOptions>
            {visible.length === 0 && <p className="px-4 py-6 text-center text-xs text-fg-muted">No matching pages.</p>}
          </Combobox>
          <p className="border-t border-line px-4 py-2 text-[10px] text-fg-muted">
            <kbd className="font-mono">↑</kbd> <kbd className="font-mono">↓</kbd> to move · <kbd className="font-mono">Enter</kbd> to open · <kbd className="font-mono">{SHORTCUT}</kbd> to toggle
          </p>
        </DialogPanel>
      </div>
    </HDialog>
  );
}
