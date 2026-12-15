import { useEffect } from "react";
import { useLocation, useSearchParams } from "react-router-dom";
import type { PageTab } from "../components/ui/PageShell";
import { useActiveTab } from "../utils/favorites";

/**
 * Active tab kept in the URL (`?tab=`), so a tab survives refresh and can be linked to.
 * An unknown or missing value falls back to the first tab. The active tab is also published so the shell can star it.
 */
export function useTabParam<T extends string>(tabs: readonly PageTab<T>[]): [T, (id: T) => void] {
  const [params, setParams] = useSearchParams();
  const { pathname } = useLocation();
  const requested = params.get("tab");
  const activeTab = tabs.find(tab => tab.id === requested) ?? tabs[0];
  const active = activeTab.id;
  const setActive = (id: T) => setParams(prev => {
    const next = new URLSearchParams(prev);
    next.set("tab", id);
    return next;
  }, { replace: true });

  const setPublished = useActiveTab(state => state.setActiveTab);
  useEffect(() => {
    setPublished({ path: pathname, id: active, label: activeTab.label });
    return () => setPublished(null);
  }, [setPublished, pathname, active, activeTab.label]);

  return [active, setActive];
}
