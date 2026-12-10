# `CisRiskAssessment`

**Source:** [`src/NocIfc.Domain/Dashboard/CisRiskAssessment.cs`](../../../../../src/NocIfc.Domain/Dashboard/CisRiskAssessment.cs)

## Purpose

Shared, non-persisted result for Global Cyber, Global Physical, Global Overall, Internal, and Unified CIS posture.

Scores are bounded to −8..+8 and use `C + L - S - N` plus an applicable hybrid offset. `C`, `L`, `S`, and `N` are each 1–5. The shared mapper assigns GREEN −8..−5, BLUE −4..−2, YELLOW −1..2, ORANGE 3..5, and RED 6..8. Assessments carry `complete`, `partial`, or `unavailable` status, as-of time, bounded evidence, component inputs, and applied adjustments; missing/stale required sources do not become zero-risk values.
