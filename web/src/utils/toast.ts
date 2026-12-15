import type { ReactNode } from "react";
import { create } from "zustand";

export type ToastTone = "info" | "success" | "warning" | "danger";

export interface ToastInput {
  tone?: ToastTone;
  title: string;
  message?: ReactNode;
  /** Milliseconds before auto-dismiss; `null` keeps it until dismissed. Defaults: 5s, or 8s for danger. */
  duration?: number | null;
  /** Stable id: a toast with the same key is replaced instead of stacked (for ongoing states). */
  key?: string;
  /** `false` hides the close button, for states that end on their own (e.g. a restore in progress). */
  dismissible?: boolean;
  action?: { label: string; href: string };
  /** Called when the user closes the toast (not on auto-dismiss or programmatic dismissal). */
  onDismiss?: () => void;
}

export interface Toast extends Required<Pick<ToastInput, "tone" | "title" | "dismissible">>, Omit<ToastInput, "tone" | "title" | "dismissible" | "duration"> {
  id: string;
  duration: number | null;
}

const MAX_TOASTS = 5;
let counter = 0;

export const useToastStore = create<{ toasts: Toast[] }>(() => ({ toasts: [] }));

/** Show a toast and return its id. Usable from anywhere, including non-React code such as the API client. */
export function toast(input: ToastInput): string {
  const id = input.key ?? `toast-${++counter}`;
  const tone = input.tone ?? "info";
  const next: Toast = {
    ...input,
    id,
    tone,
    dismissible: input.dismissible ?? true,
    duration: input.duration === undefined ? (tone === "danger" ? 8000 : 5000) : input.duration,
  };
  useToastStore.setState(state => {
    const existing = state.toasts.findIndex(t => t.id === id);
    if (existing >= 0) {
      const toasts = [...state.toasts];
      toasts[existing] = next;
      return { toasts };
    }
    return { toasts: [...state.toasts, next].slice(-MAX_TOASTS) };
  });
  return id;
}

/** Remove a toast by id or key. */
export function dismissToast(id: string) {
  useToastStore.setState(state => ({ toasts: state.toasts.filter(t => t.id !== id) }));
}
