# `CisRiskAssessmentFormatter`

**Source:** [`src/NocIfc.Application/Features/Dashboard/CisRiskAssessmentFormatter.cs`](../../../../../src/NocIfc.Application/Features/Dashboard/CisRiskAssessmentFormatter.cs)

## Purpose

Produces the deterministic CIS score/level/status, component C/L and input counts, applied settings, and bounded evidence block included in Global, Internal, and Unified briefs. `HasConflictingLevelClaim` checks named level statements in generated narrative against the assessment and its named components; conflicting output is rejected rather than shown as authoritative.
