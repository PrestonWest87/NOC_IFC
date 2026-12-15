# `DailyBriefingEntry`

**Source:** [`src/NocIfc.Domain/Reporting/DailyBriefingEntry.cs`](../../../../src/NocIfc.Domain/Reporting/DailyBriefingEntry.cs)

## Purpose

Defines stored Daily Fusion report metadata and the bounded source projections used to generate a report.

## Contract

`DailyBriefingEntry` contains database ID, report date, report content, and creation time. `DailyFusionInputs` groups articles, CISA KEVs, hazards, and cloud outages; the hazard and outage records expose only the fields used by report generation.
