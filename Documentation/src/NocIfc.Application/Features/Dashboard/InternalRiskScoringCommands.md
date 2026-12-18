# `InternalRiskScoringCommands`

**Source:** [`src/NocIfc.Application/Features/Dashboard/InternalRiskScoringCommands.cs`](../../../../../src/NocIfc.Application/Features/Dashboard/InternalRiskScoringCommands.cs)

## Purpose

Correlates the current hardware/software inventory with recent OSINT/CISA KEVs, calculates internal CIS risk, and persists one snapshot.

## Calculation flow

Inventory rows are deduplicated by IP/software name. The command loads up to 500 scored articles from 30 days and up to 300 KEVs, creates vendor/product/version search patterns, rejects known common-name collisions, and limits per-article/per-CVE asset matches. Match counts annotate hardware/software payloads and derive automatic criticality/lethality; settings select auto/manual/hybrid mode, apply countermeasures/offsets, clamp the final score to −8..8, and map it to GREEN/BLUE/YELLOW/ORANGE/RED.

The saved snapshot contains the annotated JSON and scoring mode. The rule tables, corpus filters, matching limits, and output field names are defined in this file and are covered by `InternalRiskScoringCommandsTests`.
