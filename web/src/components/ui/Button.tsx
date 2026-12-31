import { forwardRef, isValidElement, type ButtonHTMLAttributes, type ReactNode } from "react";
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

function textFromChildren(children: ReactNode): string {
  if (typeof children === "string" || typeof children === "number") return String(children).trim();
  if (Array.isArray(children)) return children.map(textFromChildren).filter(Boolean).join(" ").trim();
  if (isValidElement(children)) return textFromChildren((children.props as { children?: ReactNode }).children);
  return "";
}

type ButtonBaseProps = Omit<ButtonHTMLAttributes<HTMLButtonElement>, "size"> & {
  variant?: keyof typeof VARIANTS;
  icon?: LucideIcon;
  /** Tooltip text when the button label alone does not explain the action. */
  tooltip?: string;
  /** Shows a spinner in place of the icon and disables the button. */
  loading?: boolean;
};

/** Icon-only sizes must have an accessible label so their tooltip names the actual action. */
export type ButtonProps = ButtonBaseProps & (
  | { size: "icon" | "icon-sm"; "aria-label": string }
  | { size?: Exclude<keyof typeof SIZES, "icon" | "icon-sm">; "aria-label"?: string }
);

/**
 * Standard button. Defaults to `type="button"` so it never submits a form by accident.
 * Every button gets a hover and keyboard-focus tooltip; pass `tooltip` for a clearer description.
 */
export const Button = forwardRef<HTMLButtonElement, ButtonProps>(function Button(
  { variant = "secondary", size = "md", icon: Icon, loading = false, disabled, type = "button", tooltip, title, className, children, ...props },
  ref,
) {
  const { "aria-label": ariaLabel, ...buttonProps } = props;
  const iconClass = size === "sm" || size === "icon-sm" ? "size-3.5" : "size-4";
  const iconOnly = size === "icon" || size === "icon-sm";
  const visibleText = textFromChildren(children);
  const explicitLabel = ariaLabel?.trim();
  const label = explicitLabel || visibleText || "Action";
  const tipLabel = explicitLabel || visibleText;
  const tip = tooltip?.trim()
    || title?.trim()
    || (tipLabel ? `Select to ${tipLabel.charAt(0).toLowerCase()}${tipLabel.slice(1).replace(/[.!?]$/, "")}.` : "Use this button.");
  const button = (
    <button
      ref={ref}
      type={type}
      disabled={disabled || loading}
      aria-busy={loading || undefined}
      aria-label={explicitLabel || (iconOnly && !visibleText ? label : undefined)}
      className={cx(
        "inline-flex shrink-0 items-center justify-center rounded-sm font-semibold whitespace-nowrap transition-[color,background-color,border-color,filter,scale] duration-150 enabled:active:scale-[.97] disabled:opacity-50",
        VARIANTS[variant], SIZES[size], className,
      )}
      {...buttonProps}
    >
      {loading ? <Loader2 className={cx(iconClass, "animate-spin")} aria-hidden /> : Icon && <Icon className={iconClass} aria-hidden />}
      {children}
    </button>
  );
  return <Tooltip content={tip} wide={tip.length > 50}>{button}</Tooltip>;
});
