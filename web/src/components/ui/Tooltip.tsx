import { useEffect, useRef, type ReactNode } from "react";

const HOVER_DELAY = 350;
/** With `interactive`, time to cross the gap from the trigger into the tooltip before it closes. */
const LEAVE_GRACE = 150;
const GAP = 6;
const EDGE = 8;

/**
 * Small label (or, with `wide`, a short wrapped list) shown above (or below, near the top edge) its trigger on mouse hover after a short delay,
 * and immediately on keyboard focus. Rendered with the Popover API, so it sits in the top layer and is
 * never clipped by scrolling containers. The tooltip is hidden from assistive technology (`aria-hidden`), so the
 * trigger must carry its own accessible name. With `interactive`, the pointer
 * can move into the tooltip (to read a long list or select its text) and it stays open until the pointer leaves both.
 */
export function Tooltip({ content, wide = false, side = "top", interactive = false, children }: {
  content: ReactNode; wide?: boolean; side?: "top" | "right"; interactive?: boolean; children: ReactNode;
}) {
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
      data-tooltip-managed="true"
      // The tooltip is a DOM child of this wrapper, so entering it counts as entering the wrapper.
      onPointerEnter={event => {
        if (event.pointerType !== "mouse") return;
        clearTimeout(timer.current);
        if (!tipRef.current?.matches(":popover-open")) timer.current = setTimeout(show, HOVER_DELAY);
      }}
      onPointerLeave={() => {
        if (!interactive) return hide();
        clearTimeout(timer.current);
        timer.current = setTimeout(hide, LEAVE_GRACE);
      }}
      onPointerDown={event => { if (!(interactive && tipRef.current?.contains(event.target as Node))) hide(); }}
      onFocus={event => { if (event.target.matches(":focus-visible")) show(); }}
      onBlur={hide}
      onKeyDown={event => { if (event.key === "Escape") hide(); }}
    >
      {children}
      <span
        ref={tipRef}
        aria-hidden
        className={`${interactive ? "cursor-auto select-text" : "pointer-events-none"} fixed inset-auto m-0 w-max animate-fade-in rounded-sm border border-line bg-surface-raised px-2 py-1 text-[11px] font-medium text-fg shadow-md ${wide ? "max-w-80 whitespace-normal" : "max-w-60 whitespace-nowrap"}`}
      >
        {content}
      </span>
    </span>
  );
}
