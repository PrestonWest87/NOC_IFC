# `ReportTextSanitizer`

**Source:** [`src/NocIfc.Application/Features/Reporting/ReportTextSanitizer.cs`](../../../../../src/NocIfc.Application/Features/Reporting/ReportTextSanitizer.cs)

Removes emoji presentation code points and sequence markers (flags, keycaps, modifiers, joiners, and variation selectors) from report prose while preserving ordinary text and text-presentation symbols. `StripEmoji(null)` returns an empty string for generated/write paths; `StripEmojiIfPresent(null)` preserves null for stored read projections.

The sanitizer is used at report generation, title/body editing, save, email, and read boundaries. It does not update legacy stored rows; read models return cleaned titles and content. Browser-side report components use the matching [`reportText`](../../../../web/src/utils/reportText.md) helper. Unrelated UI text is not sanitized.
