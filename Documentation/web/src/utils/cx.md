# Module: `web/src/utils/cx.ts`

**Source:** [`web/src/utils/cx.ts`](../../../../web/src/utils/cx.ts)

`cx(...classes)` joins class names and skips falsy values. It does not de-duplicate or resolve conflicting Tailwind classes, so a component's `className` prop is for layout (margin, width, grid placement), not for restyling it.
