import { useEffect, useState } from "react";
import { AlertTriangle, CheckCircle2, Info, X, XCircle, type LucideIcon } from "lucide-react";
import { dismissToast, useToastStore, type Toast, type ToastTone } from "../../utils/toast";
import { cx } from "../../utils/cx";

const TONES: Record<ToastTone, { icon: LucideIcon; accent: string }> = {
  info: { icon: Info, accent: "text-accent-blue" },
  success: { icon: CheckCircle2, accent: "text-accent-green" },
  warning: { icon: AlertTriangle, accent: "text-accent-yellow" },
  danger: { icon: XCircle, accent: "text-accent-red" },
};

/**
 * Fixed toast region, mounted once at the app root. Bottom-right on wider screens, full width on phones.
 * Info/success toasts are announced politely; warning/danger interrupt (`role="alert"`).
 */
export function Toaster() {
  const toasts = useToastStore(state => state.toasts);
  return (
    <div
      aria-label="Notifications"
      className="pointer-events-none fixed inset-x-3 bottom-3 z-[6000] flex flex-col items-stretch gap-2 sm:inset-x-auto sm:right-5 sm:bottom-5 sm:w-[380px]"
    >
      {toasts.map(t => <ToastItem key={t.id} toast={t} />)}
    </div>
  );
}

/** One toast. Its auto-dismiss timer pauses while hovered or focused so it can be read or acted on. */
function ToastItem({ toast: t }: { toast: Toast }) {
  const [paused, setPaused] = useState(false);
  const { icon: Icon, accent } = TONES[t.tone];

  useEffect(() => {
    if (t.duration === null || paused) return;
    const timer = setTimeout(() => dismissToast(t.id), t.duration);
    return () => clearTimeout(timer);
  }, [t.id, t.duration, paused]);

  const close = () => {
    t.onDismiss?.();
    dismissToast(t.id);
  };

  return (
    <div
      role={t.tone === "warning" || t.tone === "danger" ? "alert" : "status"}
      onMouseEnter={() => setPaused(true)}
      onMouseLeave={() => setPaused(false)}
      onFocus={() => setPaused(true)}
      onBlur={() => setPaused(false)}
      className="pointer-events-auto flex animate-toast-in items-start gap-3 rounded-md border border-line bg-card px-4 py-3 text-fg shadow-lg"
    >
      <Icon className={cx("mt-0.5 size-4 shrink-0", accent)} aria-hidden />
      <div className="min-w-0 flex-1">
        <p className="text-[13px] font-semibold">{t.title}</p>
        {t.message && <div className="mt-0.5 text-xs leading-5 text-fg-secondary">{t.message}</div>}
        {t.action && (
          <a href={t.action.href} onClick={() => dismissToast(t.id)} className="mt-1.5 inline-block text-xs font-semibold text-accent-cyan hover:underline">
            {t.action.label}
          </a>
        )}
      </div>
      {t.dismissible && (
        <button type="button" onClick={close} aria-label="Dismiss notification"
          className="-mt-1 -mr-2 grid size-7 shrink-0 place-items-center rounded-sm text-fg-muted transition-colors hover:bg-surface-raised hover:text-fg">
          <X className="size-3.5" aria-hidden />
        </button>
      )}
    </div>
  );
}
