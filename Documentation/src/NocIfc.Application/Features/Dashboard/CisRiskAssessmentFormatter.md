# `CisRiskAssessmentFormatter`

**Source:** [`src/NocIfc.Application/Features/Dashboard/CisRiskAssessmentFormatter.cs`](../../../../../src/NocIfc.Application/Features/Dashboard/CisRiskAssessmentFormatter.cs)

## Purpose

Produces the deterministic CIS score/level/status, component C/L and input counts, applied settings, and bounded evidence block included in the Internal Asset Risk Brief. Global and Unified generation use `HasConflictingLevelClaim` for validation but do not append the formatted diagnostic block. The validator checks named level statements in generated narrative against the assessment and its named components; conflicting output is rejected rather than shown as authoritative.
