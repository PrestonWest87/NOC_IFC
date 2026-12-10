# `InternalRiskScoringCommands`

**Source:** [`src/NocIfc.Application/Features/Dashboard/InternalRiskScoringCommands.cs`](../../../../../src/NocIfc.Application/Features/Dashboard/InternalRiskScoringCommands.cs)

## Purpose

Correlates the current hardware/software inventory with recent OSINT/CISA KEVs, calculates internal CIS risk, and persists one snapshot.

## Calculation flow

Inventory rows are deduplicated by IP/software name. The command loads bounded WATCH-or-higher scored/eligible-uncertain articles from 30 days and the active KEV catalog, creates vendor/product/version search patterns, rejects known common-name collisions, and counts each CVE/story group once. An article must have a strong cyber signal and relevant product match; known versions require a version-specific match, and uncertainty needs corroboration or a separate exact advisory/asset match. Match counts annotate hardware/software payloads and derive automatic criticality/lethality; settings select auto/manual/hybrid mode, apply countermeasures/offsets, clamp the final score to −8..8, and map it to GREEN/BLUE/YELLOW/ORANGE/RED.

The saved snapshot contains the annotated JSON plus bounded `ScoringDetailsJson` with the exact assessment, article method version, inventory completeness, source freshness, and applied adjustments. The rule tables, corpus filters, matching limits, and output field names are defined in this file and are covered by `InternalRiskScoringCommandsTests`.
