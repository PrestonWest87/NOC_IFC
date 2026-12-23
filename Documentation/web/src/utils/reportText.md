# `reportText`

**Source:** [`web/src/utils/reportText.ts`](../../../../web/src/utils/reportText.ts)

`stripReportEmojis` removes emoji presentation, flags, keycaps, modifiers, joiners, and sequence markers from report strings while preserving ordinary text symbols when they use text presentation. It is called only by report display, title editing, save/email payload, and print paths; it is not a general-purpose UI text filter.
