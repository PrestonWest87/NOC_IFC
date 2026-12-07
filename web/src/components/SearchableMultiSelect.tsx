import { useState } from "react";
import { Combobox, ComboboxButton, ComboboxInput, ComboboxOption, ComboboxOptions } from "@headlessui/react";
import { Check, ChevronDown, X } from "lucide-react";

/** One selectable item; value is the selected identifier and label is shown and searched. */
export type SearchableMultiSelectOption = { value: string; label: string };

/**
 * Searchable multi-select on Headless UI's Combobox: type to filter, arrow keys and Enter to toggle options, Escape
 * to close. Selected items show as removable chips below. Inside a `Field`, the field's label names the input.
 */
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
  const [query, setQuery] = useState("");
  const labels = new Map(options.map(option => [option.value, option.label] as const));
  const needle = query.trim().toLocaleLowerCase();
  const visible = needle ? options.filter(option => option.label.toLocaleLowerCase().includes(needle)) : options;
  const remove = (item: string) => onChange(value.filter(entry => entry !== item));

  return (
    <div className="grid min-w-0 gap-1.5">
      <Combobox multiple immediate value={value} onChange={next => { onChange(next); setQuery(""); }} onClose={() => setQuery("")} disabled={disabled}>
        <div className="relative">
          <ComboboxInput
            aria-label={label}
            placeholder={value.length ? `${value.length} selected · search to add` : placeholder}
            value={query}
            onChange={event => setQuery(event.target.value)}
            className="h-9 w-full rounded-sm border border-line bg-field pr-8 pl-3 text-[13px] text-fg transition-[border-color,box-shadow] duration-150 placeholder:text-fg-muted focus:border-accent-cyan focus:ring-2 focus:ring-accent-cyan/25 focus:outline-none disabled:cursor-not-allowed disabled:opacity-50"
          />
          <ComboboxButton aria-label={`Show ${label} options`} className="group absolute inset-y-0 right-0 grid w-8 place-items-center text-fg-muted disabled:opacity-50">
            <ChevronDown className="size-4 transition-transform group-data-open:rotate-180" aria-hidden />
          </ComboboxButton>
        </div>
        <ComboboxOptions anchor={{ to: "bottom start", gap: 4 }} transition
          className="z-[1200] grid max-h-64 w-(--input-width) gap-0.5 overflow-y-auto rounded-sm border border-line bg-card p-1 shadow-lg transition duration-100 ease-out empty:invisible data-closed:opacity-0">
          {visible.length === 0
            ? <p className="px-2 py-1.5 text-xs text-fg-muted">{noOptionsMessage}</p>
            : visible.map(option => (
              <ComboboxOption key={option.value} value={option.value}
                className="group flex cursor-pointer items-center gap-2 rounded-sm px-2 py-1.5 text-xs text-fg data-focus:bg-surface-raised">
                <span className="grid size-4 shrink-0 place-items-center rounded-[3px] border border-line group-data-selected:border-accent-cyan group-data-selected:bg-accent-cyan">
                  <Check className="size-3 text-canvas opacity-0 group-data-selected:opacity-100" strokeWidth={3} aria-hidden />
                </span>
                <span className="[overflow-wrap:anywhere]">{option.label}</span>
              </ComboboxOption>
            ))}
        </ComboboxOptions>
      </Combobox>

      {value.length > 0 && (
        <ul aria-label={`${label} selected`} className="flex max-h-20 flex-wrap gap-1 overflow-y-auto">
          {value.map(item => {
            const text = labels.get(item) || item;
            return (
              <li key={item} className="inline-flex max-w-full items-center gap-1 rounded-full bg-surface-raised py-0.5 pr-1 pl-2 text-[11px] text-fg">
                <span title={text} className="truncate">{text}</span>
                {!disabled && (
                  <button type="button" aria-label={`Remove ${text}`} onClick={() => remove(item)}
                    className="grid size-4 place-items-center rounded-full text-fg-secondary hover:bg-card-hover hover:text-fg">
                    <X className="size-3" aria-hidden />
                  </button>
                )}
              </li>
            );
          })}
        </ul>
      )}
    </div>
  );
}
