# Module: `web/src/utils/toast.ts`

**Source:** [`web/src/utils/toast.ts`](../../../../web/src/utils/toast.ts)

Toast state and API, rendered by `Toaster` ([UI components](../components/ui/README.md)). Callable outside React, for example from the API client.

- `toast(input)` adds a toast and returns its ID. `tone` defaults to `info`; `duration` defaults to 5 s, or 8 s for `danger`, and `null` keeps it until dismissed. A repeated `key` replaces the toast with that key instead of stacking, for ongoing states. `dismissible: false` hides the close button. `action` adds a link; `onDismiss` runs only when the user closes it. At most five toasts are kept; the oldest is dropped.
- `dismissToast(idOrKey)` removes one.
- `useToastStore` holds the list; `Toast`, `ToastInput`, and `ToastTone` are the types.
