# `ICisaKevStore`

**Source:** [`src/NocIfc.Application/Abstractions/Threat/ICisaKevStore.cs`](../../../../../src/NocIfc.Application/Abstractions/Threat/ICisaKevStore.cs)

## Purpose

Persists missing KEV entries and serves a bounded date-based listing.

## Contract

`InsertMissingAsync` returns the number of new CVEs inserted and must not duplicate existing IDs. `GetRecentAsync` receives a maximum result count and `date_added` lower bound; the CISA query command validates the public 1–365 day window.
