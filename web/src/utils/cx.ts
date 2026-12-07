/**
 * Join class names, skipping falsy values. Classes are not de-duplicated or conflict-resolved, so a
 * component's `className` prop is for layout (margin, width, grid placement), not for restyling it.
 */
export const cx = (...classes: (string | false | null | undefined)[]) => classes.filter(Boolean).join(" ");
