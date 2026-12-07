import { forwardRef, type ButtonHTMLAttributes } from "react";
import { Loader2, type LucideIcon } from "lucide-react";
import { cx } from "../../utils/cx";
import { Tooltip } from "./Tooltip";

// Hover and press styles apply only while enabled, so a disabled button looks inert and shows a not-allowed cursor.
const VARIANTS = {
  primary: "bg-accent-cyan text-canvas enabled:hover:brightness-110",
  secondary: "border border-line bg-card text-fg enabled:hover:bg-card-hover",
  ghost: "text-fg-secondary enabled:hover:bg-surface-raised enabled:hover:text-fg",
  danger: "border border-accent-red/50 text-accent-red enabled:hover:bg-accent-red/10",
};

const SIZES = {
  sm: "h-7 gap-1.5 px-2.5 text-[11px]",
  md: "h-9 gap-2 px-3.5 text-xs",
  icon: "size-9",
  "icon-sm": "size-7",
};

export interface ButtonProps extends ButtonHTMLAttributes<HTMLButtonElement> {
  variant?: keyof typeof VARIANTS;
  size?: keyof typeof SIZES;
  /** Leading icon. For `icon` sizes it is the whole label, so pass `aria-label`; it is also shown as a tooltip. */
  icon?: LucideIcon;
  /** Tooltip text for icon-only buttons, when it should differ from `aria-label`. */
  tooltip?: string;
  /** Shows a spinner in place of the icon and disables the button. */
  loading?: boolean;
}

/**
 * Standard button. Defaults to `type="button"` so it never submits a form by accident.
 * Icon-only sizes (`icon`, `icon-sm`) get a tooltip from `tooltip` or `aria-label` instead of a native `title`.
 */
export const Button = forwardRef<HTMLButtonElement, ButtonProps>(function Button(
  { variant = "secondary", size = "md", icon: Icon, loading = false, disabled, type = "button", tooltip, title, className, children, ...props },
  ref,
) {
  const iconClass = size === "sm" || size === "icon-sm" ? "size-3.5" : "size-4";
  const iconOnly = size === "icon" || size === "icon-sm";
  const tip = iconOnly ? tooltip ?? props["aria-label"] ?? title : undefined;
  const button = (
    <button
      ref={ref}
      type={type}
      disabled={disabled || loading}
      aria-busy={loading || undefined}
      className={cx(
        "inline-flex shrink-0 items-center justify-center rounded-sm font-semibold whitespace-nowrap transition-[color,background-color,border-color,filter,scale] duration-150 enabled:active:scale-[.97] disabled:opacity-50",
        VARIANTS[variant], SIZES[size], className,
      )}
      title={tip ? undefined : title}
      {...props}
    >
      {loading ? <Loader2 className={cx(iconClass, "animate-spin")} aria-hidden /> : Icon && <Icon className={iconClass} aria-hidden />}
      {children}
    </button>
  );
  return tip ? <Tooltip content={tip}>{button}</Tooltip> : button;
});
