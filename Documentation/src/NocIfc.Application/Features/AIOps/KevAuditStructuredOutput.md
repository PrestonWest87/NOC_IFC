# `KevAuditStructuredOutput`

**Source:** [`src/NocIfc.Application/Features/AIOps/KevAuditStructuredOutput.cs`](../../../../../src/NocIfc.Application/Features/AIOps/KevAuditStructuredOutput.cs)

## Contract and validation

Defines the validated decision and reduction records used by the Security Audit workflow. `TryParseBatch` accepts only bounded JSON with exactly one decision for every supplied KEV record. Each decision must use the exact property set, match an expected record ID and CVE, include a Boolean match value, a rationale no longer than 1,000 characters, and the citation `CISA-KEV:<record_id>`. Successful output is returned in the input record order.

`TryParseReduction` requires the exact reduction property set and requires its ordered record-ID, CVE-ID, and citation arrays to match the validated matches exactly. The summary must include exactly the expected CVE and KEV citation sets. Responses are limited to 64,000 characters and JSON depth 8; reduction summaries are limited to 8,000 characters.

Malformed, missing, duplicate, extra, or mismatched output returns `false`; callers must treat it as an incomplete audit, never as a clear result. The parser does not perform product matching or calculate coverage counts.
