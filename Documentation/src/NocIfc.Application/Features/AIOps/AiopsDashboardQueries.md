# `AiopsDashboardQueries`

**Source:** [`src/NocIfc.Application/Features/AIOps/AiopsDashboardQueries.cs`](../../../../../src/NocIfc.Application/Features/AIOps/AiopsDashboardQueries.cs)

## Purpose

Builds site-scoped AIOps board inputs and applies site authorization to dashboard mutations.

## Read flow

Non-administrators obtain locations filtered by their effective site types (`user.Access.CanAccessSiteType`); their allowed site-name set is then passed to alert/event/count queries and rechecked on returned rows. Administrators use a null site filter. The board also includes unresolved outages, locations, and process-local investigation state; timeline events are limited to 50. `GetGlobalInputsAsync` is internal to all-site analysis.

## Mutation flow

Acknowledge, dispatch, needs-dispatch, maintenance, and resolution methods compute the caller's site-name set and pass it with actor/time to the store. Acknowledge-site first resolves a site ID, checks scope, then acknowledges only uncorrelated unresolved alerts. Maintenance ETR must be ISO `yyyy-MM-dd`; outcome enums preserve scope, invalid-date, and not-found distinctions.
