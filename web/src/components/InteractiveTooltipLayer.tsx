import { useEffect, useRef, useState } from "react";

const SHOW_DELAY = 350;
const GAP = 6;
const EDGE = 8;
const INTERACTIVE_SELECTOR = [
  "button",
  'a[href]',
  "summary",
  "input:not([type='hidden'])",
  "select",
  "textarea",
  "[role='button']",
  "[role='tab']",
  "[role='menuitem']",
  "[role='option']",
  "[role='radio']",
  "[role='checkbox']",
  "[role='switch']",
  "[role='combobox']",
].join(",");

interface ActiveTooltip {
  target: HTMLElement;
  text: string;
}

function findControl(target: EventTarget | null): HTMLElement | null {
  if (!(target instanceof Element)) return null;
  const control = target.closest<HTMLElement>(INTERACTIVE_SELECTOR);
  if (!control || control.closest("[data-tooltip-managed='true']") || control.closest("[aria-hidden='true']")) return null;
  return control;
}

function controlLabel(control: HTMLElement): string {
  const direct = control.getAttribute("aria-label")?.trim();
  if (direct) return direct;

  const labelledBy = control.getAttribute("aria-labelledby");
  if (labelledBy) {
    const text = labelledBy.split(/\s+/)
      .map(id => document.getElementById(id)?.textContent?.trim() ?? "")
      .filter(Boolean)
      .join(" ");
    if (text) return text;
  }

  const labels = "labels" in control ? (control as HTMLInputElement).labels : null;
  const fieldLabel = labels ? Array.from(labels).map(label => label.textContent?.trim() ?? "").filter(Boolean).join(" ") : "";
  const parentLabel = control.closest("label")?.textContent?.trim() ?? "";
  const text = fieldLabel || parentLabel || control.getAttribute("placeholder") || control.innerText || control.textContent || "";
  return text.replace(/\s+/g, " ").trim();
}

function tooltipText(control: HTMLElement): string | null {
  const explicit = control.getAttribute("data-tooltip")?.trim()
    || control.getAttribute("aria-description")?.trim();
  if (explicit) return explicit;
  // A native title already provides a tooltip for this control.
  if (control.hasAttribute("title")) return null;

  const label = controlLabel(control);
  if (!label) return null;
  const role = control.getAttribute("role");
  const tag = control.tagName.toLowerCase();

  if (role === "tab") return `Open ${label}.`;
  if (role === "link" || tag === "a") return `Go to ${label}.`;
  if (role === "option" || role === "radio" || role === "menuitem") return `Choose ${label}.`;
  if (role === "checkbox" || role === "switch") return `Turn ${label} on or off.`;
  if (tag === "input" || tag === "select" || tag === "textarea") return `Enter or choose ${label}.`;
  if (tag === "summary") return `Show or hide ${label}.`;
  return /[.!?]$/.test(label) ? label : `${label}.`;
}

/** Adds hover and keyboard-focus tooltips to clickable controls that do not use the shared Tooltip component. */
export function InteractiveTooltipLayer() {
  const tooltipRef = useRef<HTMLSpanElement>(null);
  const timerRef = useRef<number | null>(null);
  const pendingRef = useRef<HTMLElement | null>(null);
  const [active, setActive] = useState<ActiveTooltip | null>(null);
  const activeRef = useRef<ActiveTooltip | null>(null);

  useEffect(() => {
    activeRef.current = active;
  }, [active]);

  useEffect(() => {
    tooltipRef.current?.setAttribute("popover", "manual");
  }, []);

  useEffect(() => {
    const clearTimer = () => {
      if (timerRef.current !== null) window.clearTimeout(timerRef.current);
      timerRef.current = null;
      pendingRef.current = null;
    };

    const hide = () => {
      clearTimer();
      setActive(null);
    };

    const show = (control: HTMLElement, immediate: boolean) => {
      const text = tooltipText(control);
      if (!text) return;
      if (activeRef.current?.target === control || pendingRef.current === control) return;
      clearTimer();
      pendingRef.current = control;
      const reveal = () => {
        if (control.isConnected) setActive({ target: control, text });
        pendingRef.current = null;
        timerRef.current = null;
      };
      if (immediate) reveal();
      else timerRef.current = window.setTimeout(reveal, SHOW_DELAY);
    };

    const leftControl = (event: PointerEvent | FocusEvent) => {
      const control = findControl(event.target);
      const related = event.relatedTarget;
      const current = activeRef.current?.target ?? pendingRef.current;
      if (control && related instanceof Node && control.contains(related)) return;
      if (current && related instanceof Node && current.contains(related)) return;
      if (control || current) hide();
    };

    const onPointerOver = (event: PointerEvent) => {
      if (event.pointerType !== "mouse") return;
      const control = findControl(event.target);
      if (control) show(control, false);
    };

    const onFocusIn = (event: FocusEvent) => {
      const control = findControl(event.target);
      if (control?.matches(":focus-visible")) show(control, true);
    };

    const onEscape = (event: KeyboardEvent) => {
      if (event.key === "Escape") hide();
    };

    document.addEventListener("pointerover", onPointerOver, true);
    document.addEventListener("pointerout", leftControl, true);
    document.addEventListener("focusin", onFocusIn);
    document.addEventListener("focusout", leftControl);
    document.addEventListener("keydown", onEscape, true);
    return () => {
      hide();
      document.removeEventListener("pointerover", onPointerOver, true);
      document.removeEventListener("pointerout", leftControl, true);
      document.removeEventListener("focusin", onFocusIn);
      document.removeEventListener("focusout", leftControl);
      document.removeEventListener("keydown", onEscape, true);
    };
  }, []);

  useEffect(() => {
    const tooltip = tooltipRef.current;
    if (!tooltip || !active) return;
    if (!tooltip.matches(":popover-open")) tooltip.showPopover();

    const place = () => {
      if (!active.target.isConnected) {
        setActive(null);
        return;
      }
      const trigger = active.target.getBoundingClientRect();
      const box = tooltip.getBoundingClientRect();
      const topAbove = trigger.top - box.height - GAP;
      const top = topAbove >= EDGE ? topAbove : trigger.bottom + GAP;
      const left = Math.min(
        Math.max(trigger.left + trigger.width / 2 - box.width / 2, EDGE),
        window.innerWidth - box.width - EDGE,
      );
      tooltip.style.top = `${top}px`;
      tooltip.style.left = `${left}px`;
    };

    place();
    window.addEventListener("resize", place);
    window.addEventListener("scroll", place, true);
    return () => {
      window.removeEventListener("resize", place);
      window.removeEventListener("scroll", place, true);
      if (tooltip.matches(":popover-open")) tooltip.hidePopover();
    };
  }, [active]);

  return (
    <span
      ref={tooltipRef}
      aria-hidden="true"
      className="fixed inset-auto m-0 w-max max-w-80 rounded-sm border border-line bg-surface-raised px-2 py-1 text-[11px] font-medium text-fg shadow-md"
    >
      {active?.text}
    </span>
  );
}
