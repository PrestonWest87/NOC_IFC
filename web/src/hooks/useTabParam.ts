import { useSearchParams } from "react-router-dom";
import type { PageTab } from "../components/ui/PageShell";

/**
 * Active tab kept in the URL (`?tab=`), so a tab survives refresh and can be linked to.
 * An unknown or missing value falls back to the first tab.
 */
export function useTabParam<T extends string>(tabs: readonly PageTab<T>[]): [T, (id: T) => void] {
  const [params, setParams] = useSearchParams();
  const requested = params.get("tab");
  const active = tabs.find(tab => tab.id === requested)?.id ?? tabs[0].id;
  const setActive = (id: T) => setParams(prev => {
    const next = new URLSearchParams(prev);
    next.set("tab", id);
    return next;
  }, { replace: true });
  return [active, setActive];
}
