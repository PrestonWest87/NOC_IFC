# `InteractiveTooltipLayer`

**Source:** [`web/src/components/InteractiveTooltipLayer.tsx`](../../../../web/src/components/InteractiveTooltipLayer.tsx)

The [application shell](../../../../web/src/App.tsx) mounts this layer once. It adds tooltips to eligible interactive controls that do not already use a managed tooltip or a native `title`. It listens at the document level, so dynamically rendered controls can use it without registering handlers themselves.

The layer uses `data-tooltip` or `aria-description` when present. Otherwise it builds a short instruction from the control's accessible label, associated form label, placeholder, or visible text. It skips controls inside a tooltip-managed region or an `aria-hidden="true"` region.

Mouse hover opens after 350 ms. Keyboard focus opens immediately only for `:focus-visible`. Leaving the control or pressing Escape hides the tooltip. Touch does not open it. A manual browser popover is positioned above the control when there is room, otherwise below it, and is kept inside the horizontal viewport edges. The tooltip is hidden from assistive technology; the control's existing accessible name remains the source of its label.
