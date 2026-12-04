import {
  createContext, forwardRef, useContext, useId,
  type InputHTMLAttributes, type ReactNode, type SelectHTMLAttributes, type TextareaHTMLAttributes,
} from "react";
import { ChevronDown } from "lucide-react";
import { cx } from "../../utils/cx";

/** Ids a `Field` hands to the control inside it, so the label, hint, and error are announced with it. */
const FieldContext = createContext<{ id?: string; describedBy?: string; invalid?: boolean }>({});

const CONTROL = "w-full rounded-sm border border-line bg-field text-[13px] text-fg transition-[border-color,box-shadow] duration-150 placeholder:text-fg-muted focus:border-accent-cyan focus:ring-2 focus:ring-accent-cyan/25 focus:outline-none disabled:cursor-not-allowed disabled:opacity-50 aria-invalid:border-accent-red";

/** Props shared by the controls; `id` and ARIA links come from the surrounding `Field` when present. */
function useFieldProps(id?: string) {
  const field = useContext(FieldContext);
  return {
    id: id ?? field.id,
    "aria-describedby": field.describedBy,
    "aria-invalid": field.invalid || undefined,
  };
}

/** Label, control, and optional hint or error. Wrap one `Input`, `Select`, or `Textarea`. */
export function Field({ label, hint, error, required, className, children }: {
  label: ReactNode;
  hint?: ReactNode;
  /** Replaces the hint and marks the control invalid. */
  error?: ReactNode;
  required?: boolean;
  className?: string;
  children: ReactNode;
}) {
  const id = useId();
  const noteId = `${id}-note`;
  const note = error || hint;
  return (
    <FieldContext.Provider value={{ id, describedBy: note ? noteId : undefined, invalid: Boolean(error) }}>
      <div className={cx("grid content-start gap-1.5", className)}>
        <label htmlFor={id} className="text-[11px] font-semibold text-fg-secondary">
          {label}{required && <span className="ml-0.5 text-accent-red" aria-hidden>*</span>}
        </label>
        {children}
        {note && <p id={noteId} className={cx("text-[11px]", error ? "text-accent-red" : "text-fg-muted")}>{note}</p>}
      </div>
    </FieldContext.Provider>
  );
}

export const Input = forwardRef<HTMLInputElement, InputHTMLAttributes<HTMLInputElement>>(function Input({ id, className, ...props }, ref) {
  return <input ref={ref} {...useFieldProps(id)} className={cx(CONTROL, "h-9 px-3", className)} {...props} />;
});

export const Textarea = forwardRef<HTMLTextAreaElement, TextareaHTMLAttributes<HTMLTextAreaElement>>(function Textarea({ id, className, ...props }, ref) {
  return <textarea ref={ref} {...useFieldProps(id)} className={cx(CONTROL, "min-h-24 px-3 py-2 leading-5", className)} {...props} />;
});

/** Native select with the app's chevron; pass `<option>` children. */
export const Select = forwardRef<HTMLSelectElement, SelectHTMLAttributes<HTMLSelectElement>>(function Select({ id, className, children, ...props }, ref) {
  return (
    <div className={cx("relative", className)}>
      <select ref={ref} {...useFieldProps(id)} className={cx(CONTROL, "h-9 appearance-none pr-8 pl-3")} {...props}>
        {children}
      </select>
      <ChevronDown className="pointer-events-none absolute top-1/2 right-2.5 size-4 -translate-y-1/2 text-fg-muted" aria-hidden />
    </div>
  );
});

/** Checkbox with its label; the whole row is clickable. */
export const Checkbox = forwardRef<HTMLInputElement, Omit<InputHTMLAttributes<HTMLInputElement>, "type"> & { label: ReactNode }>(
  function Checkbox({ label, className, ...props }, ref) {
    return (
      <label className={cx("inline-flex cursor-pointer items-center gap-2 text-[13px] text-fg has-disabled:cursor-not-allowed has-disabled:opacity-50", className)}>
        <input ref={ref} type="checkbox" className="size-4 shrink-0 accent-accent-cyan" {...props} />
        {label}
      </label>
    );
  },
);

/** Native file picker styled to match the other controls. */
export const FileInput = forwardRef<HTMLInputElement, Omit<InputHTMLAttributes<HTMLInputElement>, "type">>(function FileInput({ id, className, ...props }, ref) {
  return (
    <input
      ref={ref}
      type="file"
      {...useFieldProps(id)}
      className={cx(
        "block w-full text-xs text-fg-secondary file:mr-3 file:h-8 file:cursor-pointer file:rounded-sm file:border file:border-line file:bg-surface-raised file:px-3 file:text-xs file:font-semibold file:text-fg file:transition-colors hover:file:bg-card-hover disabled:opacity-50",
        className,
      )}
      {...props}
    />
  );
});
