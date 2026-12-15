# `CisaKevQueries`

**Source:** [`src/NocIfc.Application/Features/Threat/CisaKevQueries.cs`](../../../../../src/NocIfc.Application/Features/Threat/CisaKevQueries.cs)

## Purpose

Validates the public CISA KEV list query and applies its date cutoff.

## Bounds

Limit must be 1–200 and `daysBack` 1–365. The command converts the lookback to a UTC `date_added` cutoff and delegates ordered retrieval to `ICisaKevStore`.
