import { forwardRef, type ButtonHTMLAttributes } from "react";
import { Loader2, type LucideIcon } from "lucide-react";
import { cx } from "../../utils/cx";

const VARIANTS = {
  primary: "bg-accent-cyan text-canvas hover:brightness-110",
  secondary: "border border-line bg-card text-fg hover:bg-card-hover",
  ghost: "text-fg-secondary hover:bg-surface-raised hover:text-fg",
  danger: "border border-accent-red/50 text-accent-red hover:bg-accent-red/10",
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
  /** Leading icon. For `icon` sizes it is the whole label, so pass `aria-label`. */
  icon?: LucideIcon;
  /** Shows a spinner in place of the icon and disables the button. */
  loading?: boolean;
}

/** Standard button. Defaults to `type="button"` so it never submits a form by accident. */
export const Button = forwardRef<HTMLButtonElement, ButtonProps>(function Button(
  { variant = "secondary", size = "md", icon: Icon, loading = false, disabled, type = "button", className, children, ...props },
  ref,
) {
  const iconClass = size === "sm" || size === "icon-sm" ? "size-3.5" : "size-4";
  return (
    <button
      ref={ref}
      type={type}
      disabled={disabled || loading}
      aria-busy={loading || undefined}
      className={cx(
        "inline-flex shrink-0 items-center justify-center rounded-sm font-semibold whitespace-nowrap transition-[color,background-color,border-color,filter,scale] duration-150 active:scale-[.97] disabled:pointer-events-none disabled:opacity-50",
        VARIANTS[variant], SIZES[size], className,
      )}
      {...props}
    >
      {loading ? <Loader2 className={cx(iconClass, "animate-spin")} aria-hidden /> : Icon && <Icon className={iconClass} aria-hidden />}
      {children}
    </button>
  );
});
