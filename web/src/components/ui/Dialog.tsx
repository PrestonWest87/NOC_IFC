import { useEffect, useRef, type ReactNode } from "react";
import { X } from "lucide-react";
import { cx } from "../../utils/cx";
import { Button } from "./Button";

const SIZES = { sm: "w-[min(26rem,calc(100vw-2rem))]", md: "w-[min(36rem,calc(100vw-2rem))]", lg: "w-[min(56rem,calc(100vw-2rem))]" };

/**
 * Modal built on the native `<dialog>`: focus is trapped and restored by the browser, Escape and
 * a backdrop click call `onClose`. Content mounts only while open.
 */
export function Dialog({ open, onClose, title, description, footer, size = "md", children }: {
  open: boolean;
  onClose: () => void;
  title: ReactNode;
  description?: ReactNode;
  /** Action buttons, right-aligned. */
  footer?: ReactNode;
  size?: keyof typeof SIZES;
  children?: ReactNode;
}) {
  const ref = useRef<HTMLDialogElement>(null);

  useEffect(() => {
    const dialog = ref.current;
    if (!dialog) return;
    if (open && !dialog.open) dialog.showModal();
    if (!open && dialog.open) dialog.close();
  }, [open]);

  return (
    <dialog
      ref={ref}
      onClose={onClose}
      onClick={event => { if (event.target === ref.current) onClose(); }}
      className={cx("m-auto max-h-[85dvh] border border-line bg-card p-0 text-fg shadow-lg backdrop:bg-black/50 backdrop:backdrop-blur-[2px] open:animate-page-in", SIZES[size])}
    >
      {open && (
        <div className="flex max-h-[85dvh] flex-col">
          <header className="flex items-start gap-4 border-b border-line px-5 py-4">
            <div className="min-w-0">
              <h2 className="text-sm font-semibold">{title}</h2>
              {description && <p className="mt-1 text-xs text-fg-muted">{description}</p>}
            </div>
            <Button variant="ghost" size="icon-sm" icon={X} aria-label="Close" onClick={onClose} className="-mt-1 -mr-2 ml-auto" />
          </header>
          {children && <div className="min-h-0 overflow-y-auto px-5 py-4 text-[13px]">{children}</div>}
          {footer && <footer className="flex flex-wrap justify-end gap-2 border-t border-line px-5 py-3">{footer}</footer>}
        </div>
      )}
    </dialog>
  );
}
