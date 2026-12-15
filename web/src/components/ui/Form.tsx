import { createContext, forwardRef, useContext, type InputHTMLAttributes, type ReactNode, type SelectHTMLAttributes, type TextareaHTMLAttributes } from "react";
import {
  Checkbox as HCheckbox, Description, Field as HField, Input as HInput, Label, Select as HSelect, Textarea as HTextarea,
} from "@headlessui/react";
import { Check, ChevronDown } from "lucide-react";
import { cx } from "../../utils/cx";

/**
 * Form controls built on Headless UI. Inside a `Field`, Headless UI links the label, hint, and error to the control
 * (ids, `aria-labelledby`, `aria-describedby`); a field with an `error` marks its control invalid.
 */
const InvalidContext = createContext(false);

const CONTROL = "w-full rounded-sm border border-line bg-field text-[13px] text-fg transition-[border-color,box-shadow] duration-150 placeholder:text-fg-muted focus:border-accent-cyan focus:ring-2 focus:ring-accent-cyan/25 focus:outline-none disabled:cursor-not-allowed disabled:opacity-50 data-invalid:border-accent-red";

/** Label, control, and optional hint or error. Wrap one `Input`, `Select`, `Textarea`, or other Headless UI control. */
export function Field({ label, hint, error, required, className, children }: {
  label: ReactNode;
  hint?: ReactNode;
  /** Replaces the hint and marks the control invalid. */
  error?: ReactNode;
  required?: boolean;
  className?: string;
  children: ReactNode;
}) {
  const note = error || hint;
  return (
    <InvalidContext.Provider value={Boolean(error)}>
      <HField className={cx("grid content-start gap-1.5", className)}>
        <Label className="text-[11px] font-semibold text-fg-secondary">
          {label}{required && <span className="ml-0.5 text-accent-red" aria-hidden>*</span>}
        </Label>
        {children}
        {note && <Description className={cx("text-[11px]", error ? "text-accent-red" : "text-fg-muted")}>{note}</Description>}
      </HField>
    </InvalidContext.Provider>
  );
}

/** `invalid` marks a control outside a `Field` (for example a table cell); inside a `Field`, its `error` does it. */
export const Input = forwardRef<HTMLInputElement, InputHTMLAttributes<HTMLInputElement> & { invalid?: boolean }>(function Input({ className, invalid, ...props }, ref) {
  const fieldInvalid = useContext(InvalidContext);
  return <HInput ref={ref} invalid={invalid || fieldInvalid} className={cx(CONTROL, "h-9 px-3", className)} {...props} />;
});

export const Textarea = forwardRef<HTMLTextAreaElement, TextareaHTMLAttributes<HTMLTextAreaElement>>(function Textarea({ className, ...props }, ref) {
  return <HTextarea ref={ref} invalid={useContext(InvalidContext)} className={cx(CONTROL, "min-h-24 px-3 py-2 leading-5", className)} {...props} />;
});

/** Native select with the app's chevron; pass `<option>` children. `className` applies to the wrapper (for width). */
export const Select = forwardRef<HTMLSelectElement, SelectHTMLAttributes<HTMLSelectElement>>(function Select({ className, children, ...props }, ref) {
  return (
    <div className={cx("relative", className)}>
      <HSelect ref={ref} invalid={useContext(InvalidContext)} className={cx(CONTROL, "h-9 appearance-none pr-8 pl-3")} {...props}>
        {children}
      </HSelect>
      <ChevronDown className="pointer-events-none absolute top-1/2 right-2.5 size-4 -translate-y-1/2 text-fg-muted" aria-hidden />
    </div>
  );
});

/** Checkbox with its label; the whole row is clickable. `onChange` receives the new checked state. */
export function Checkbox({ label, checked, defaultChecked, onChange, disabled, name, className }: {
  label: ReactNode;
  checked?: boolean;
  defaultChecked?: boolean;
  onChange?: (checked: boolean) => void;
  disabled?: boolean;
  name?: string;
  className?: string;
}) {
  return (
    <HField disabled={disabled} className={cx("inline-flex cursor-pointer items-center gap-2 text-[13px] text-fg data-disabled:cursor-not-allowed data-disabled:opacity-50", className)}>
      <HCheckbox checked={checked} defaultChecked={defaultChecked} onChange={onChange} name={name}
        className="group grid size-4 shrink-0 place-items-center rounded-[3px] border border-line bg-field transition-colors data-checked:border-accent-cyan data-checked:bg-accent-cyan">
        <Check className="size-3 text-canvas opacity-0 group-data-checked:opacity-100" strokeWidth={3} aria-hidden />
      </HCheckbox>
      <Label className="cursor-[inherit]">{label}</Label>
    </HField>
  );
}

/** Native file picker styled to match the other controls. */
export const FileInput = forwardRef<HTMLInputElement, Omit<InputHTMLAttributes<HTMLInputElement>, "type">>(function FileInput({ className, ...props }, ref) {
  return (
    <HInput
      ref={ref}
      type="file"
      className={cx(
        "block w-full text-xs text-fg-secondary file:mr-3 file:h-8 file:cursor-pointer file:rounded-sm file:border file:border-line file:bg-surface-raised file:px-3 file:text-xs file:font-semibold file:text-fg file:transition-colors hover:file:bg-card-hover disabled:opacity-50",
        className,
      )}
      {...props}
    />
  );
}
);
