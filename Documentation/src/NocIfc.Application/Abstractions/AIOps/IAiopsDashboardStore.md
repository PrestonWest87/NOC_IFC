# `IAiopsDashboardStore`

**Source:** [`src/NocIfc.Application/Abstractions/AIOps/IAiopsDashboardStore.cs`](../../../../../src/NocIfc.Application/Abstractions/AIOps/IAiopsDashboardStore.cs)

## Purpose

Persistence boundary for site-scoped AIOps reads and workflow mutations.

## Contract

Read methods accept optional allowed-site sets for alerts, events, and counts; outage reads are global and filtered by the application query. Mutations cover acknowledgment, alert-ID access validation, dispatch, needs-dispatch, maintenance, and resolution. Scope-sensitive writes receive the permitted sites and actor/time explicitly; result enums distinguish denied/not-found/precondition failures from success.
