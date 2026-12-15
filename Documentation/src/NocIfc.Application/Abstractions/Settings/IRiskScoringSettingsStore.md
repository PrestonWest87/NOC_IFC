# `IRiskScoringSettingsStore`

**Source:** [`src/NocIfc.Application/Abstractions/Settings/IRiskScoringSettingsStore.cs`](../../../../../src/NocIfc.Application/Abstractions/Settings/IRiskScoringSettingsStore.cs)

## Purpose

Reads and writes persisted scoring modes, baselines, manual overrides, offsets, and countermeasures.

## Contract

`GetAsync` may return `null` before configuration is initialized. `UpdateAsync` writes the complete validated `RiskScoringSettings` value; range and mode validation are owned by `RiskScoringCommands`.
