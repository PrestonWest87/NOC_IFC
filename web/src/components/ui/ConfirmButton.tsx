import { useState, type ReactNode } from "react";
import { Button, type ButtonProps } from "./Button";
import { Dialog } from "./Dialog";
import { Field, Input } from "./Form";

/**
 * Button that asks for confirmation in a dialog before running `onConfirm`, replacing `window.confirm`.
 * `requireText` makes the operator type a word (e.g. a site name or "DELETE") to enable the confirm button.
 */
export function ConfirmButton({ confirmTitle, confirmDescription, confirmLabel = "Confirm", requireText, onConfirm, variant = "danger", children, ...props }: ButtonProps & {
  confirmTitle: string;
  confirmDescription?: ReactNode;
  confirmLabel?: string;
  requireText?: string;
  onConfirm: () => void;
}) {
  const [open, setOpen] = useState(false);
  const [typed, setTyped] = useState("");
  const close = () => { setOpen(false); setTyped(""); };
  const ready = !requireText || typed.trim() === requireText;

  return (
    <>
      <Button variant={variant} {...props} onClick={() => setOpen(true)}>{children}</Button>
      <Dialog
        open={open}
        onClose={close}
        size="sm"
        title={confirmTitle}
        description={confirmDescription}
        footer={<>
          <Button variant="ghost" onClick={close}>Cancel</Button>
          <Button variant={variant === "danger" ? "danger" : "primary"} disabled={!ready} onClick={() => { close(); onConfirm(); }}>{confirmLabel}</Button>
        </>}
      >
        {requireText && (
          <Field label={<>Type <strong className="font-mono text-fg">{requireText}</strong> to confirm</>}>
            <Input value={typed} onChange={e => setTyped(e.target.value)} autoFocus autoComplete="off" spellCheck={false} />
          </Field>
        )}
      </Dialog>
    </>
  );
}
