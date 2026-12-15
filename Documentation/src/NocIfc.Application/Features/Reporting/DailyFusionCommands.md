# `DailyFusionCommands`

**Source:** [`src/NocIfc.Application/Features/Reporting/DailyFusionCommands.cs`](../../../../../src/NocIfc.Application/Features/Reporting/DailyFusionCommands.cs)

## Purpose

Generates and stores the previous Chicago calendar day's Daily Fusion report.

## Flow

The command requires enabled AI, computes prior-day Central boundaries as UTC (including DST), loads bounded cyber/KEV/hazard/cloud inputs, and summarizes each domain through provider-aware map/reduce. It synthesizes the final Markdown report; if final synthesis is empty/failed it uses the completed domain summaries as deterministic fallback, then upserts by local report date. Provider failure and disabled AI return a failed result without saving.
