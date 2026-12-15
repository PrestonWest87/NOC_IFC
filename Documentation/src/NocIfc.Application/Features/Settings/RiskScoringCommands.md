# `RiskScoringCommands`

**Source:** [`src/NocIfc.Application/Features/Settings/RiskScoringCommands.cs`](../../../../../src/NocIfc.Application/Features/Settings/RiskScoringCommands.cs)

## Purpose

Reads and validates persisted global/internal scoring configuration.

## Validation

Modes are `auto`, `manual`, or `hybrid`. Baselines and criticality/lethality overrides are 0–5; risk offsets are −3..3; system/network countermeasures are 1–5. Empty updates and NaN/out-of-range values are rejected before `IRiskScoringSettingsStore.UpdateAsync`.
