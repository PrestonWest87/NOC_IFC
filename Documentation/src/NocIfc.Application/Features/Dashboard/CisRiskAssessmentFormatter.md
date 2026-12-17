# `CisRiskAssessmentFormatter`

**Source:** [`src/NocIfc.Application/Features/Dashboard/CisRiskAssessmentFormatter.cs`](../../../../../src/NocIfc.Application/Features/Dashboard/CisRiskAssessmentFormatter.cs)

## Purpose

Formats the deterministic CIS score/level/status, component C/L and input counts, applied settings, and bounded evidence for callers that need a full diagnostic block. Current Global, Unified, and Internal brief generators use the formatter's validation and diagnostic-detection helpers but do not pass or append the formatted block. Conflicting named levels or reintroduced diagnostic blocks are rejected rather than saved.
