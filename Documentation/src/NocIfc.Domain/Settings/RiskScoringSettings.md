# `RiskScoringSettings`

**Source:** [`src/NocIfc.Domain/Settings/RiskScoringSettings.cs`](../../../../src/NocIfc.Domain/Settings/RiskScoringSettings.cs)

## Purpose

Carries persisted global, physical, and internal CIS-scoring choices and overrides between the settings store and application use cases.

## Contract

`ScoringMode` selects automatic/manual/hybrid behavior. Nullable baseline, criticality/lethality, risk-offset, and countermeasure fields mean an override may be absent; validation and score calculations are implemented in application features, not this record.
