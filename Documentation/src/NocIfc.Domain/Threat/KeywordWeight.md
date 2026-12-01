# `KeywordWeight`

**Source:** [`src/NocIfc.Domain/Threat/KeywordWeight.cs`](../../../../src/NocIfc.Domain/Threat/KeywordWeight.cs)

## Purpose

Carries a configured scoring term and its integer weight. `KeywordScore` is the result returned by deterministic scoring.

## Contract

`KeywordWeight.Word` is the term to match and `Weight` is its configured contribution. `KeywordScore.Score` is the computed total and `Reasons` contains matched terms; ranking and bounds belong to `NocIfc.Application.Features.Threat.KeywordScorer`.
