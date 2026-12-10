# `ExecutiveIntel`

**Source:** [`src/NocIfc.Domain/Dashboard/ExecutiveIntel.cs`](../../../../src/NocIfc.Domain/Dashboard/ExecutiveIntel.cs)

## Purpose

Defines the source inputs, annotated evidence, applied overrides, and final report model for Global Risk executive intelligence.

## Contract

Inputs include scoring settings, history, cyber/physical candidate articles, feed reliability/source sync state, active/recent KEVs, crime, and active warning count. The report carries formatted text plus separate calculated Cyber, Physical, and Overall `CisRiskAssessment` records, raw articles/crime, current scores and baselines, scoring mode, and automatic-versus-used override values. It is a calculation result, not a persistence model.
