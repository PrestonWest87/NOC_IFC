import { useEffect, useId, useRef, type ReactNode } from "react";
import { Tab, TabGroup, TabList } from "@headlessui/react";
import type { LucideIcon } from "lucide-react";
import { cx } from "../../utils/cx";

/** One selectable section. `danger` marks destructive areas such as a danger zone. */
export interface Section<T extends string = string> {
  id: T;
  label: string;
  icon?: LucideIcon;
  danger?: boolean;
}

/** Sections under an optional group heading. */
export interface SectionGroup<T extends string = string> {
  label?: string;
  sections: readonly Section<T>[];
}

/**
 * Settings-style layout: a grouped section list beside the active section's content, on Headless UI Tabs (vertical:
 * Up/Down, Home, and End move between sections and select them). At `lg` and up the list is a vertical rail; below
 * it, a horizontally scrolling row without group headings. Pair with `useTabParam` to keep the section in the URL.
 */
export function SectionLayout<T extends string>({ groups, active, onChange, label, children }: {
  groups: readonly SectionGroup<T>[];
  active: T;
  onChange: (id: T) => void;
  /** Accessible name for the section list. */
  label: string;
  children: ReactNode;
}) {
  const idPrefix = useId().replace(/:/g, "");
  const listRef = useRef<HTMLDivElement>(null);
  const sections = groups.flatMap(group => group.sections);

  // In the horizontal (small-screen) row, keep the active section visible, e.g. when opened from a link.
  useEffect(() => {
    listRef.current?.querySelector<HTMLElement>(`#${idPrefix}-tab-${active}`)?.scrollIntoView({ block: "nearest", inline: "nearest" });
  }, [active, idPrefix]);

  return (
    <TabGroup vertical selectedIndex={Math.max(0, sections.findIndex(section => section.id === active))} onChange={index => onChange(sections[index].id)}
      className="grid gap-5 lg:grid-cols-[220px_minmax(0,1fr)] lg:gap-8 3xl:grid-cols-[240px_minmax(0,1fr)]">
      <TabList
        ref={listRef}
        aria-label={label}
        className="-mx-4 flex gap-1 overflow-x-auto border-b border-line px-4 pb-2 [scrollbar-width:none] sm:mx-0 sm:px-0 lg:sticky lg:top-6 lg:flex-col lg:gap-0 lg:self-start lg:overflow-visible lg:border-r lg:border-b-0 lg:pr-4 lg:pb-0"
      >
        {groups.map((group, groupIndex) => (
          <div key={group.label ?? groupIndex} className="contents lg:block">
            {group.label && (
              <p aria-hidden className={cx("mb-2 hidden px-3 text-[10px] font-semibold tracking-[.13em] text-fg-muted uppercase lg:block", groupIndex > 0 && "mt-5")}>
                {group.label}
              </p>
            )}
            {group.sections.map(({ id, label: sectionLabel, icon: Icon, danger }) => (
              <Tab
                key={id}
                id={`${idPrefix}-tab-${id}`}
                aria-controls={`${idPrefix}-panel`}
                className={cx(
                  "flex shrink-0 items-center gap-2.5 rounded-md px-3 py-2 text-left text-xs whitespace-nowrap transition-colors duration-150 focus-visible:-outline-offset-2 lg:w-full lg:rounded-none lg:border-l-2 lg:border-transparent lg:py-2.5",
                  "data-hover:bg-surface-raised/60 data-selected:bg-surface-raised data-selected:font-semibold data-selected:text-fg lg:data-selected:border-accent-cyan",
                  danger ? "text-accent-red" : "text-fg-secondary data-hover:text-fg",
                )}
              >
                {Icon && <Icon className="size-4 shrink-0" strokeWidth={1.7} aria-hidden />}
                {sectionLabel}
              </Tab>
            ))}
          </div>
        ))}
      </TabList>

      <div key={active} id={`${idPrefix}-panel`} role="tabpanel" aria-labelledby={`${idPrefix}-tab-${active}`} className="min-w-0 animate-fade-in">
        {children}
      </div>
    </TabGroup>
  );
}

/** Heading row at the top of a section: title and description, with optional status on the right. */
export function SectionHeader({ title, description, status }: { title: ReactNode; description?: ReactNode; status?: ReactNode }) {
  return (
    <div className="flex flex-col gap-2 border-b border-line pb-4 sm:flex-row sm:items-start sm:justify-between sm:gap-6">
      <div className="min-w-0">
        <h2 className="text-sm font-semibold text-fg">{title}</h2>
        {description && <p className="mt-1 text-xs text-fg-muted">{description}</p>}
      </div>
      {status && <div className="shrink-0">{status}</div>}
    </div>
  );
}
