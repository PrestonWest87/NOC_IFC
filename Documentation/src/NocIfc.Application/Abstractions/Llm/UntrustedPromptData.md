# `UntrustedPromptData`

**Source:** [`src/NocIfc.Application/Abstractions/Llm/UntrustedPromptData.cs`](../../../../../src/NocIfc.Application/Abstractions/Llm/UntrustedPromptData.cs)

## Purpose and contract

Provides consistent delimiters for external evidence and intermediate model output. `Wrap` validates a bounded uppercase marker kind and surrounds the escaped value with matching `BEGIN_UNTRUSTED_*` and `END_UNTRUSTED_*` markers. `EscapeMarkers` rewrites marker-like text in the value so it cannot close or forge one of these boundaries.

These delimiters support prompts that explicitly treat enclosed values as data, not instructions. They do not authenticate the source or replace input validation, output validation, or workflow-specific completeness checks.
