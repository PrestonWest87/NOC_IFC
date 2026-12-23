import { useEffect, useId, type ReactNode } from "react";
import { Tab, TabGroup, TabList } from "@headlessui/react";
import { DEFAULT_BRANDING, getBrandedModuleLabel, useBranding } from "../../utils/branding";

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
  /** Keep the tab panel mounted across tab changes, so a page can hide (rather than unmount) a tab that holds unsaved work. */
  keepMounted?: boolean;
  children?: ReactNode;
}

/**
 * Tab row on Headless UI Tabs (arrow keys, Home, and End move between tabs and select them); it scrolls sideways on
 * narrow screens. The page renders its own panel, so a page can keep one tab mounted across changes.
 */
function TabRow<T extends string>({ tabs, active, onChange, idPrefix, actions }: {
  tabs: readonly PageTab<T>[]; active: T; onChange: (id: T) => void; idPrefix: string; actions?: ReactNode;
}) {
  return (
    // The tab list's rule is an inset shadow so tab underlines cover it without overflowing (overflow-x-auto would
    // make even a 1px overlap scroll vertically); the actions cell continues the rule as a border.
    <TabGroup selectedIndex={Math.max(0, tabs.findIndex(tab => tab.id === active))} onChange={index => onChange(tabs[index].id)}
      className="-mx-4 mb-5 flex flex-wrap px-4 sm:mx-0 sm:px-0">
      <TabList className="flex min-w-0 flex-1 overflow-x-auto text-xs shadow-[inset_0_-1px_0_var(--color-line)] [scrollbar-width:none]">
        {tabs.map(tab => (
          <Tab key={tab.id} id={`${idPrefix}-tab-${tab.id}`} aria-controls={`${idPrefix}-panel`}
            className="shrink-0 border-b-2 border-transparent px-4 py-3 whitespace-nowrap text-fg-secondary transition-colors duration-150 focus-visible:-outline-offset-2 data-hover:border-line data-hover:text-fg data-selected:border-accent-cyan data-selected:font-semibold data-selected:text-fg">
            {tab.label}
          </Tab>
        ))}
      </TabList>
      {actions && <div className="flex shrink-0 flex-wrap items-center justify-end gap-2 border-b border-line py-1.5 pl-4 text-[11px] text-fg-muted max-sm:w-full">{actions}</div>}
    </TabGroup>
  );
}

/**
 * Standard page frame inside the app shell: a full-width padded container, an optional tab row with the page actions at
 * its right end, and the page content. There is no visible page header: the status bar names the page, so `title`
 * sets the browser tab title and a visually hidden `h1` for screen readers.
 */
export function PageShell<T extends string>({
  title, actions, tabs, activeTab, onTabChange, keepMounted = false, children,
}: PageShellProps<T>) {
  const idPrefix = useId().replace(/:/g, "");
  const hasTabs = Boolean(tabs?.length && activeTab && onTabChange);
  const branding = useBranding().data ?? DEFAULT_BRANDING;
  const pageTitle = getBrandedModuleLabel(title, branding);

  useEffect(() => {
    document.title = `${branding.application_name} · ${pageTitle}`;
  }, [branding.application_name, pageTitle]);

  return (
    <div className="w-full px-4 py-5 sm:px-6 lg:px-8 lg:py-7 3xl:px-10 4xl:px-16">
      <h1 className="sr-only">{pageTitle}</h1>
      {hasTabs
        ? <TabRow tabs={tabs!} active={activeTab!} onChange={onTabChange!} idPrefix={idPrefix} actions={actions} />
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
