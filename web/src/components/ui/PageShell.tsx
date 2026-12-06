import { useEffect, useId, useRef, type KeyboardEvent, type ReactNode } from "react";

/** One tab in a page's tab row. */
export interface PageTab<T extends string = string> {
  id: T;
  label: string;
}

interface PageShellProps<T extends string> {
  /** Browser tab title and the page's (visually hidden) heading; the status bar already shows the page name. */
  title: string;
  /** Right end of the tab row (or a slim row of its own without tabs): buttons, or status text such as "Updated 10:34 CT". */
  actions?: ReactNode;
  tabs?: readonly PageTab<T>[];
  activeTab?: T;
  onTabChange?: (id: T) => void;
  /** `full` drops the max width for map and board pages that should use the whole screen. */
  width?: "contained" | "full";
  /** Keep the tab panel mounted across tab changes, so a page can hide (rather than unmount) a tab that holds unsaved work. */
  keepMounted?: boolean;
  children?: ReactNode;
}

/** Accessible tab row: arrow keys, Home, and End move between tabs; it scrolls sideways on narrow screens. */
function TabList<T extends string>({ tabs, active, onChange, idPrefix, actions }: {
  tabs: readonly PageTab<T>[]; active: T; onChange: (id: T) => void; idPrefix: string; actions?: ReactNode;
}) {
  const listRef = useRef<HTMLDivElement>(null);

  const onKeyDown = (event: KeyboardEvent) => {
    const index = tabs.findIndex(tab => tab.id === active);
    const target = { ArrowRight: index + 1, ArrowLeft: index - 1, Home: 0, End: tabs.length - 1 }[event.key];
    if (target === undefined) return;
    event.preventDefault();
    const next = tabs[(target + tabs.length) % tabs.length];
    onChange(next.id);
    listRef.current?.querySelector<HTMLElement>(`#${idPrefix}-tab-${next.id}`)?.focus();
  };

  return (
    // The tab list keeps its own bottom rule (selected tabs overlap it); the actions cell continues the rule.
    <div className="-mx-4 mb-5 flex flex-wrap px-4 sm:mx-0 sm:px-0">
      <div ref={listRef} role="tablist" onKeyDown={onKeyDown}
        className="flex min-w-0 flex-1 overflow-x-auto border-b border-line text-xs [scrollbar-width:none]">
      {tabs.map(tab => {
        const selected = tab.id === active;
        return (
          <button
            key={tab.id}
            id={`${idPrefix}-tab-${tab.id}`}
            type="button"
            role="tab"
            aria-selected={selected}
            aria-controls={`${idPrefix}-panel`}
            tabIndex={selected ? 0 : -1}
            onClick={() => onChange(tab.id)}
            className={`-mb-px shrink-0 border-b-2 px-4 py-3 focus-visible:-outline-offset-2 whitespace-nowrap transition-colors duration-150 ${selected
              ? "border-accent-cyan font-semibold text-fg"
              : "border-transparent text-fg-secondary hover:border-line hover:text-fg"}`}
          >
            {tab.label}
          </button>
        );
      })}
    </div>
      {actions && <div className="flex shrink-0 flex-wrap items-center justify-end gap-2 border-b border-line py-1.5 pl-4 text-[11px] text-fg-muted max-sm:w-full">{actions}</div>}
    </div>
  );
}

/**
 * Standard page frame inside the app shell: a width-scaled container, an optional tab row with the page actions at
 * its right end, and the page content. There is no visible page header: the status bar names the page, so `title`
 * sets the browser tab title and a visually hidden `h1` for screen readers.
 */
export function PageShell<T extends string>({
  title, actions, tabs, activeTab, onTabChange, width = "contained", keepMounted = false, children,
}: PageShellProps<T>) {
  const idPrefix = useId().replace(/:/g, "");
  const hasTabs = Boolean(tabs?.length && activeTab && onTabChange);

  useEffect(() => {
    document.title = `IFC · ${title}`;
  }, [title]);

  return (
    <div className={`mx-auto w-full px-4 py-5 sm:px-6 lg:px-8 lg:py-7 3xl:px-10 4xl:px-16 ${width === "contained" ? "max-w-[1460px] 3xl:max-w-[1700px] 4xl:max-w-[2100px]" : ""}`}>
      <h1 className="sr-only">{title}</h1>
      {hasTabs
        ? <TabList tabs={tabs!} active={activeTab!} onChange={onTabChange!} idPrefix={idPrefix} actions={actions} />
        : actions && <div className="mb-4 flex flex-wrap items-center justify-end gap-2 text-[11px] text-fg-muted">{actions}</div>}

      {hasTabs ? (
        <div key={keepMounted ? undefined : activeTab} id={`${idPrefix}-panel`} role="tabpanel" aria-labelledby={`${idPrefix}-tab-${activeTab}`} className="animate-fade-in">
          {children}
        </div>
      ) : children}
    </div>
  );
}

/**
 * Bordered content section with an optional header. `flush` removes body padding (for tables and maps)
 * and separates the header with a rule.
 */
export function Panel({ title, description, action, flush = false, className = "", children }: {
  title?: ReactNode;
  description?: ReactNode;
  action?: ReactNode;
  flush?: boolean;
  className?: string;
  children: ReactNode;
}) {
  const hasHeader = Boolean(title || action);
  return (
    <section className={`min-w-0 border border-line bg-card ${className}`}>
      {hasHeader && (
        <header className={`flex items-start justify-between gap-4 px-5 ${flush ? "border-b border-line py-3.5" : "pt-4 pb-3"}`}>
          <div className="min-w-0">
            {title && <h2 className="text-sm font-semibold text-fg">{title}</h2>}
            {description && <p className="mt-1 text-[11px] text-fg-muted">{description}</p>}
          </div>
          {action && <div className="shrink-0 text-[11px]">{action}</div>}
        </header>
      )}
      <div className={flush ? "" : hasHeader ? "px-5 pb-4" : "px-5 py-4"}>{children}</div>
    </section>
  );
}
