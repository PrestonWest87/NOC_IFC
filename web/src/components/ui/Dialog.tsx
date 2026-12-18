import type { ReactNode } from "react";
import { Description, DialogBackdrop, DialogPanel, DialogTitle, Dialog as HDialog } from "@headlessui/react";
import { X } from "lucide-react";
import { cx } from "../../utils/cx";
import { Button } from "./Button";

const SIZES = { sm: "w-[min(26rem,calc(100vw-2rem))]", md: "w-[min(36rem,calc(100vw-2rem))]", lg: "w-[min(56rem,calc(100vw-2rem))]" };

/**
 * Modal built on Headless UI's Dialog: focus is trapped and restored, Escape and a backdrop click call `onClose`,
 * and nested dialogs (a confirmation inside a dialog) work. Content mounts only while open. It stacks above the
 * window-fill map (z-index 1000) and below toasts.
 */
export function Dialog({ open, onClose, title, description, footer, size = "md", dismissible = true, children }: {
  open: boolean;
  onClose: () => void;
  title: ReactNode;
  description?: ReactNode;
  /** Action buttons, right-aligned. */
  footer?: ReactNode;
  size?: keyof typeof SIZES;
  /** When false, Escape and backdrop clicks do nothing; only the close button and footer actions close it. */
  dismissible?: boolean;
  children?: ReactNode;
}) {
  return (
    <HDialog open={open} onClose={dismissible ? onClose : () => {}} className="relative z-[1100]">
      <DialogBackdrop transition className="fixed inset-0 bg-black/50 backdrop-blur-[2px] transition-opacity duration-200 ease-out data-closed:opacity-0" />
      <div className="fixed inset-0 grid place-items-center overflow-y-auto p-4">
        <DialogPanel transition
          className={cx("flex max-h-[85dvh] flex-col border border-line bg-card text-fg shadow-lg transition duration-200 ease-snappy data-closed:translate-y-1 data-closed:opacity-0", SIZES[size])}>
          <header className="flex items-start gap-4 border-b border-line px-5 py-4">
            <div className="min-w-0">
              <DialogTitle className="text-sm font-semibold">{title}</DialogTitle>
              {description && <Description className="mt-1 text-xs text-fg-muted">{description}</Description>}
            </div>
            <Button variant="ghost" size="icon-sm" icon={X} aria-label="Close" onClick={onClose} className="-mt-1 -mr-2 ml-auto" />
          </header>
          {children && <div className="min-h-0 overflow-y-auto px-5 py-4 text-[13px]">{children}</div>}
          {footer && <footer className="flex flex-wrap justify-end gap-2 border-t border-line px-5 py-3">{footer}</footer>}
        </DialogPanel>
      </div>
    </HDialog>
  );
}
