import { useEffect, useRef, type ReactNode } from "react";

const HOVER_DELAY = 350;
const GAP = 6;
const EDGE = 8;

/**
 * Small label (or, with `wide`, a short wrapped list) shown above (or below, near the top edge) its trigger on mouse hover after a short delay,
 * and immediately on keyboard focus. Rendered with the Popover API, so it sits in the top layer and is
 * never clipped by scrolling containers. It repeats the trigger's accessible name, so it is hidden from
 * assistive technology (`aria-hidden`); the trigger must carry its own `aria-label`.
 */
export function Tooltip({ content, wide = false, side = "top", children }: { content: ReactNode; wide?: boolean; side?: "top" | "right"; children: ReactNode }) {
  const triggerRef = useRef<HTMLSpanElement>(null);
  const tipRef = useRef<HTMLSpanElement>(null);
  const timer = useRef<ReturnType<typeof setTimeout>>(undefined);

  const show = () => {
    // The wrapper is `display: contents` (so layout classes on the trigger keep working); measure the trigger itself.
    const trigger = triggerRef.current?.firstElementChild;
    const tip = tipRef.current;
    if (!trigger || !tip || !tip.isConnected) return;
    if (!tip.matches(":popover-open")) tip.showPopover();
    const box = trigger.getBoundingClientRect();
    const { width, height } = tip.getBoundingClientRect();
    if (side === "right") {
      tip.style.top = `${Math.max(box.top + box.height / 2 - height / 2, EDGE)}px`;
      tip.style.left = `${box.right + GAP}px`;
      return;
    }
    const above = box.top - height - GAP;
    const top = above >= EDGE ? above : box.bottom + GAP;
    const left = Math.min(Math.max(box.left + box.width / 2 - width / 2, EDGE), window.innerWidth - width - EDGE);
    tip.style.top = `${top}px`;
    tip.style.left = `${left}px`;
  };

  const hide = () => {
    clearTimeout(timer.current);
    if (tipRef.current?.matches(":popover-open")) tipRef.current.hidePopover();
  };

  useEffect(() => {
    // React 18's DOM types do not include the `popover` attribute yet.
    tipRef.current?.setAttribute("popover", "manual");
    return () => clearTimeout(timer.current);
  }, []);

  return (
    <span
      ref={triggerRef}
      className="contents"
      onPointerEnter={event => {
        if (event.pointerType !== "mouse") return;
        clearTimeout(timer.current);
        timer.current = setTimeout(show, HOVER_DELAY);
      }}
      onPointerLeave={hide}
      onPointerDown={hide}
      onFocus={event => { if (event.target.matches(":focus-visible")) show(); }}
      onBlur={hide}
      onKeyDown={event => { if (event.key === "Escape") hide(); }}
    >
      {children}
      <span
        ref={tipRef}
        aria-hidden
        className={`pointer-events-none fixed inset-auto m-0 w-max animate-fade-in rounded-sm border border-line bg-surface-raised px-2 py-1 text-[11px] font-medium text-fg shadow-md ${wide ? "max-w-80 whitespace-normal" : "max-w-60 whitespace-nowrap"}`}
      >
        {content}
      </span>
    </span>
  );
}
