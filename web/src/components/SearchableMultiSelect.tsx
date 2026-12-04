import { useId, useState } from "react";
import { Check, ChevronDown, X } from "lucide-react";
import { cx } from "../utils/cx";

/** One selectable item; value is the selected identifier and label is shown and searched. */
export type SearchableMultiSelectOption = { value: string; label: string };

/** Searchable checkbox multi-select that returns selected values and renders removable chips. */
export function SearchableMultiSelect({
  label, options, value, onChange, disabled = false, placeholder = "Choose items", noOptionsMessage = "No matching items.",
}: {
  label: string;
  options: SearchableMultiSelectOption[];
  value: string[];
  onChange: (value: string[]) => void;
  disabled?: boolean;
  placeholder?: string;
  noOptionsMessage?: string;
}) {
  const [open, setOpen] = useState(false);
  const [search, setSearch] = useState("");
  const panelId = useId();
  const selected = new Set(value);
  const optionsByValue = new Map(options.map(option => [option.value, option] as const));
  const searchText = search.trim().toLocaleLowerCase();
  const visibleOptions = options.filter(option => !searchText || option.label.toLocaleLowerCase().includes(searchText));

  const toggle = (item: string) => onChange(selected.has(item) ? value.filter(valueItem => valueItem !== item) : [...value, item]);

  return (
    <div className="grid min-w-0 gap-1.5">
      <button
        type="button"
        aria-expanded={open}
        aria-controls={open ? panelId : undefined}
        aria-label={`${label}, ${value.length ? `${value.length} selected` : "none selected"}`}
        disabled={disabled}
        onClick={() => setOpen(current => !current)}
        className="flex h-9 w-full items-center justify-between gap-2 rounded-sm border border-line bg-field px-3 text-left text-[13px] text-fg transition-colors enabled:hover:border-fg-muted disabled:opacity-50"
      >
        <span className={value.length ? "" : "text-fg-muted"}>{value.length ? `${value.length} selected` : placeholder}</span>
        <ChevronDown className={cx("size-4 text-fg-muted transition-transform", open && "rotate-180")} aria-hidden />
      </button>

      {value.length > 0 && (
        <div aria-label={`${label} selected items`} className="flex max-h-20 flex-wrap gap-1 overflow-y-auto">
          {value.map(item => {
            const text = optionsByValue.get(item)?.label || item;
            return (
              <span key={item} className="inline-flex max-w-full items-center gap-1 rounded-full bg-surface-raised py-0.5 pr-1 pl-2 text-[11px] text-fg">
                <span title={text} className="truncate">{text}</span>
                {!disabled && (
                  <button type="button" aria-label={`Remove ${text}`} onClick={() => toggle(item)}
                    className="grid size-4 place-items-center rounded-full text-fg-secondary hover:bg-card-hover hover:text-fg">
                    <X className="size-3" aria-hidden />
                  </button>
                )}
              </span>
            );
          })}
        </div>
      )}

      {open && (
        <div id={panelId} className="grid animate-fade-in gap-1.5 rounded-sm border border-line bg-card p-2 shadow-md">
          <input
            type="search"
            aria-label={`Search ${label}`}
            placeholder={`Search ${label.toLocaleLowerCase()}`}
            value={search}
            onChange={event => setSearch(event.target.value)}
            className="h-8 w-full rounded-sm border border-line bg-field px-2 text-xs text-fg placeholder:text-fg-muted focus:border-accent-cyan focus:outline-none"
          />
          <div role="group" aria-label={`${label} options`} className="grid max-h-60 gap-0.5 overflow-y-auto">
            {visibleOptions.map(option => (
              <label key={option.value} className={cx("flex cursor-pointer items-center gap-2 rounded-sm px-1.5 py-1 text-xs text-fg hover:bg-surface-raised", selected.has(option.value) && "bg-surface-raised")}>
                <input type="checkbox" className="size-4 shrink-0 accent-accent-cyan" checked={selected.has(option.value)} disabled={disabled} onChange={() => toggle(option.value)} />
                <span className="[overflow-wrap:anywhere]">{option.label}</span>
                {selected.has(option.value) && <Check className="ml-auto size-3.5 shrink-0 text-accent-green" aria-hidden />}
              </label>
            ))}
            {visibleOptions.length === 0 && <small className="p-2 text-fg-muted">{noOptionsMessage}</small>}
          </div>
        </div>
      )}
    </div>
  );
}
