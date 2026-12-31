# Documentation Standard

Use this standard when writing or reviewing user guides, procedures, technical references, and source-mirrored pages in this repository. It applies the principles of ISO 24495-1:2023. It does not claim certification or formal conformity.

## Write for a specific reader

At the start of each page, name its audience and purpose. Put the key result or first action near the top. Organize the rest in the order the reader needs it.

Choose a page type:

- **Guide:** helps someone complete a task.
- **Procedure:** gives safe, ordered steps to change or recover the system.
- **Reference:** defines current behavior, fields, routes, permissions, or limits.
- **Architecture:** explains component responsibilities and boundaries.
- **Source page:** explains one source file, its callers, and its effects.
- **Audit:** records what was checked, the result, and any limits.

Do not make one page serve every audience. Link a short task guide to a detailed technical reference.

## Make information easy to find and understand

- Use familiar words, active voice, and direct sentences.
- Give each sentence and paragraph one main idea. Split long explanations into steps, bullets, tables, or subsections.
- Use headings that tell readers what they will find in the section.
- Explain a technical term or abbreviation when the reader first needs it. Use the glossary for terms shared across pages.
- Keep exact route names, permission IDs, configuration keys, units, and source labels unchanged. Explain what they mean.
- Use numbered steps for procedures, bullets for unordered choices, and tables for comparisons or field lists.
- Distinguish verified facts, source claims, analysis, uncertainty, and unknowns. Missing or stale data is not an all-clear.
- Give specific dates, time zones, limits, and status values instead of vague terms such as “soon,” “regularly,” or “normally.”
- Explain what an action does not do when that limit could affect a decision.
- Remove duplicate guidance. Maintain one canonical explanation and link to it.

Plain language does not mean removing a material detail, constraint, caveat, or required action. Technical references may use specialist terms when their audience needs them.

## Make procedures safe to use

Every procedure that changes data or service state must state:

- the intended environment and required access;
- prerequisites, including a verified backup when required;
- the exact steps and commands;
- the expected result and how to verify it;
- the failure path, recovery option, and actions to avoid.

Use placeholders for hostnames, accounts, addresses, tokens, and example customer data. Never include a real secret or production record. Label a destructive action before showing its command or control.

## Separate current and historical behavior

Source code and tracked configuration define current behavior. Label migration compatibility, retired features, release history, and old database shapes as historical. Do not describe removed code as part of the current runtime.

When behavior changes, update the affected user or operations guide, technical contract, and source-mirrored pages in the same change. Update links when pages move.

## Review before completing a change

1. Compare factual claims with current source code or tracked configuration.
2. Check that the page identifies its audience, purpose, scope, and limits.
3. Check commands, permission IDs, dates, time zones, counts, and example values.
4. Run `node scripts/check-documentation.mjs`.
5. Run `git diff --check`.
6. Record checks not run and any remaining uncertainty in the audit or change summary.

See [Code Reference](CODE_REFERENCE.md) for source-page coverage and [Documentation Audit](DOCUMENTATION_AUDIT.md) for current verification results.
